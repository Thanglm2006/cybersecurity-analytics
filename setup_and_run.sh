#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

DW_DSN="${DW_DSN:-postgresql://dw_user:dw_password@localhost:5432/unsw_nb15}"
DW_API_DW_DSN="${DW_API_DW_DSN:-postgresql://soc_api_ro:soc_api_readonly_change_me@localhost:5432/unsw_nb15}"
DW_API_CORS_ORIGINS="${DW_API_CORS_ORIGINS:-http://localhost:5200,http://localhost:5201,https://dw.caelestial.cv,https://dw-design.caelestial.cv}"
TEMPORAL_TCN_MODEL_PATH="${TEMPORAL_TCN_MODEL_PATH:-$ROOT_DIR/models/unsw_nb15_temporal_tcn.pt}"
PG_CONTAINER="${PG_CONTAINER:-unsw-nb15-postgres}"
LOG_DIR="$ROOT_DIR/logs"
FORCE_ETL=0
FORCE_TCN=0

for arg in "$@"; do
  case "$arg" in
    --force-etl) FORCE_ETL=1 ;;
    --force-tcn) FORCE_TCN=1 ;;
    *) echo "Unknown option: $arg (supported: --force-etl, --force-tcn)"; exit 1 ;;
  esac
done

mkdir -p "$LOG_DIR"

echo "==> [1/7] Checking raw data files..."
for i in 1 2 3 4; do
  if [[ ! -f "data/raw/UNSW-NB15_${i}.csv" ]]; then
    echo "ERROR: Missing data/raw/UNSW-NB15_${i}.csv"
    exit 1
  fi
done
echo "    OK: Found all 4 raw CSV files."

echo "==> [2/7] Starting PostgreSQL container ($PG_CONTAINER)..."
if docker ps -a --format '{{.Names}}' | grep -qx "$PG_CONTAINER"; then
  docker start "$PG_CONTAINER" >/dev/null
else
  docker compose -f infra/docker-compose.yml up -d
fi

for _ in $(seq 1 30); do
  if docker exec "$PG_CONTAINER" pg_isready -U dw_user -d unsw_nb15 >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
docker exec "$PG_CONTAINER" pg_isready -U dw_user -d unsw_nb15 >/dev/null
echo "    OK: PostgreSQL is ready."

echo "==> [3/7] Checking Python dependencies..."
if ! python3 -c "import pandas, numpy, fastapi, uvicorn, pydantic_settings, psycopg, psycopg_pool, sklearn, torch" >/dev/null 2>&1; then
  echo "    Installing dependencies from requirements.txt and ml/requirements.txt..."
  python3 -m pip install --user -r requirements.txt -r ml/requirements.txt
else
  echo "    OK: Python dependencies already installed."
fi

if ! python3 -c "import torch" >/dev/null 2>&1; then
  echo "    Installing CPU PyTorch for TemporalMultiTaskTCN inference..."
  python3 -m pip install --user torch --index-url https://download.pytorch.org/whl/cpu
fi

echo "==> [4/7] Applying DDL & checking warehouse data..."
docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/01_ddl.sql >/dev/null
docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/02_seed_dimensions.sql >/dev/null

STG_ROWS=$(docker exec "$PG_CONTAINER" psql -tAc "SELECT count(*) FROM stg.flow_clean;" -U dw_user -d unsw_nb15 2>/dev/null | tr -d '[:space:]' || echo "0")
FC_ROWS=$(docker exec "$PG_CONTAINER" psql -tAc "SELECT count(*) FROM dw.fact_connection;" -U dw_user -d unsw_nb15 2>/dev/null | tr -d '[:space:]' || echo "0")
FTV_ROWS=$(docker exec "$PG_CONTAINER" psql -tAc "SELECT count(*) FROM dw.fact_traffic_volume;" -U dw_user -d unsw_nb15 2>/dev/null | tr -d '[:space:]' || echo "0")
FSE_ROWS=$(docker exec "$PG_CONTAINER" psql -tAc "SELECT count(*) FROM dw.fact_security_event;" -U dw_user -d unsw_nb15 2>/dev/null | tr -d '[:space:]' || echo "0")

if [[ "$FORCE_ETL" -eq 1 || "${STG_ROWS:-0}" -lt 2540047 ]]; then
  echo "    Running ETL (staging rows: ${STG_ROWS:-0}) — this may take a few minutes..."
  DW_DSN="$DW_DSN" python3 -m etl.run_etl
  docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/03_load_dw.sql >/dev/null
elif [[ "${FC_ROWS:-0}" -lt 2540047 || "${FTV_ROWS:-0}" -lt 2540047 || "${FSE_ROWS:-0}" -lt 321283 ]]; then
  echo "    Staging complete ($STG_ROWS rows), reloading DW facts (fc=${FC_ROWS:-0}, ftv=${FTV_ROWS:-0}, fse=${FSE_ROWS:-0})..."
  docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/03_load_dw.sql >/dev/null
else
  echo "    OK: Warehouse already loaded (fc=$FC_ROWS, ftv=$FTV_ROWS, fse=$FSE_ROWS). Skipping ETL/DW load."
fi

FC_ROWS=$(docker exec "$PG_CONTAINER" psql -tAc "SELECT count(*) FROM dw.fact_connection;" -U dw_user -d unsw_nb15 2>/dev/null | tr -d '[:space:]' || echo "0")

docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/04_mart.sql >/dev/null
echo "    Building deep security analytics materialized views..."
docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/07_deep_security_mart.sql >/dev/null
echo "    Building OLAP cube materialized view..."
docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/09_olap_and_analytics.sql >/dev/null
echo "    Building Dashboard v2 views (mart.v_flow, hourly, minute, behavior)..."
docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/11_dashboard_v2.sql >/dev/null
docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/05_readonly_role.sql >/dev/null
docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/08_incident_response.sql >/dev/null
echo "    Loading reference attack events (UNSW-NB15_LIST_EVENTS.csv)..."
DW_DSN="$DW_DSN" python3 -m etl.load_events
echo "    Running reconciliation check..."
docker exec -i "$PG_CONTAINER" psql -v ON_ERROR_STOP=1 -U dw_user -d unsw_nb15 < sql/06_reconcile.sql

echo "==> [5/7] Checking and scoring Temporal TCN..."
if [[ ! -f "$TEMPORAL_TCN_MODEL_PATH" ]]; then
  echo "    WARNING: Missing $TEMPORAL_TCN_MODEL_PATH; skipping TCN scoring."
else
  echo "    OK: Found $TEMPORAL_TCN_MODEL_PATH (served via /api/v1/tcn/*)."
  TCN_ROWS=$(docker exec "$PG_CONTAINER" psql -tAc "SELECT count(*) FROM dw.fact_temporal_detection WHERE model_version = 'unsw_nb15_temporal_tcn';" -U dw_user -d unsw_nb15 2>/dev/null | tr -d '[:space:]' || echo "0")
  if [[ "$FORCE_TCN" -eq 1 || "${TCN_ROWS:-0}" -lt "${FC_ROWS:-0}" ]]; then
    DW_DSN="$DW_DSN" TEMPORAL_TCN_MODEL_PATH="$TEMPORAL_TCN_MODEL_PATH" python3 -m ml.evaluate_raw_capture \
      data/raw/UNSW-NB15_1.csv data/raw/UNSW-NB15_2.csv \
      data/raw/UNSW-NB15_3.csv data/raw/UNSW-NB15_4.csv --score-to-warehouse
  else
    echo "    OK: TCN predictions already cover the loaded flows (use --force-tcn to rescore)."
  fi
fi

echo "==> [6/7] Building frontend apps (hashed bundles, immune to Cloudflare cache)..."
if [[ ! -d "frontend/node_modules" ]]; then
  (cd frontend && npm install --no-audit --no-fund)
fi
(cd frontend && npm run build >/dev/null)
echo "    OK: frontend built."

if [[ ! -d "frontend-design/node_modules" ]]; then
  (cd frontend-design && npm install --no-audit --no-fund)
fi
(cd frontend-design && npm run build >/dev/null)
echo "    OK: frontend-design built."

echo "==> [7/7] Starting Backend (:8091), Dashboard (:5200) & Design Portal (:5201)..."
if [[ -f "$ROOT_DIR/stop_all.sh" ]]; then
  bash "$ROOT_DIR/stop_all.sh" >/dev/null 2>&1 || true
fi

nohup env DW_API_DW_DSN="$DW_API_DW_DSN" DW_API_CORS_ORIGINS="$DW_API_CORS_ORIGINS" \
  TEMPORAL_TCN_MODEL_PATH="$TEMPORAL_TCN_MODEL_PATH" \
  python3 -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8091 \
  > "$LOG_DIR/backend.log" 2>&1 &
echo $! > "$LOG_DIR/backend.pid"

(
  cd frontend
  nohup ./node_modules/.bin/vite preview --host 0.0.0.0 --port 5200 \
    > "$LOG_DIR/frontend.log" 2>&1 &
  echo $! > "$LOG_DIR/frontend.pid"
)

(
  cd frontend-design
  nohup ./node_modules/.bin/vite preview --host 0.0.0.0 --port 5201 \
    > "$LOG_DIR/design.log" 2>&1 &
  echo $! > "$LOG_DIR/design.pid"
)

for _ in $(seq 1 20); do
  if curl -fsS http://localhost:8091/readyz >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

echo ""
echo "=========================================================="
echo " ALL SET!"
echo "   Backend API   : http://localhost:8091/docs (https://dw-api.caelestial.cv/docs)"
echo "   Ready check   : $(curl -sS http://localhost:8091/readyz || echo 'check logs/backend.log')"
echo "   Dashboard     : http://localhost:5200 (https://dw.caelestial.cv)"
echo "   Design Portal : http://localhost:5201 (https://dw-design.caelestial.cv)"
echo ""
echo " Logs:"
echo "   tail -f logs/backend.log logs/frontend.log logs/design.log"
echo ""
echo " Stop services:"
echo "   bash stop_all.sh"
echo ""
echo " SSH tunnel from Windows:"
echo "   ssh -L 5200:localhost:5200 -L 5201:localhost:5201 -L 8091:localhost:8091 $USER@<SERVER_IP>"
echo "=========================================================="
