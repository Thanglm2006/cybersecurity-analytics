# UNSW-NB15 Cybersecurity Analytics & SOC Data Warehouse

End-to-end cybersecurity analytics platform built on the **UNSW-NB15** dataset:

`CSV -> pandas ETL -> PostgreSQL (stg -> dw -> mart) -> FastAPI read-only API -> React SOC Dashboard`  
`mart.v_flow_features -> 3-layer ML Pipeline (Binary / Multiclass / Anomaly) -> dw.fact_detection`

Official dataset source: [The UNSW-NB15 Dataset - UNSW Research](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

## Architecture Overview

| Layer | Folder | Purpose |
|---|---|---|
| Raw & Metadata | `data/` | Metadata CSVs committed in `data/metadata/`; large raw CSVs in `data/raw/` (gitignored) |
| Warehouse SQL | `sql/` | DDL, seed dimensions, DW load, 13 SOC/ML `mart` views, read-only API role (`soc_api_ro`), reconciliation gates |
| Batch ETL | `etl/` | Chunked pandas extract, cleaning, port hex parsing, duplicate flagging, PostgreSQL `COPY` load |
| 3-Layer ML Pipeline | `ml/` | Leak-free feature engineering (`full` & `no_ttl` ablation), binary/multiclass/anomaly training, batch scoring back to `dw.fact_detection` |
| Backend API | `backend/` | Read-only FastAPI service reading exclusively from `mart.*`, OpenAPI `/docs`, request logging, CORS allowlist |
| SOC Dashboard | `frontend/` | React + Vite + ECharts + TanStack Query/Table + Zod, 4 routes with URL-synced filters |
| Tests & Reports | `tests/`, `reports/` | Transform, API contract, ML pipeline tests, audit & reconciliation JSON reports |

## Quick Start

1. **Start PostgreSQL (`postgres:16-alpine`)**:
   ```bash
   docker compose -f infra/docker-compose.yml up -d
   ```

2. **Initialize schema, seed dimensions, and run ETL** (requires UNSW-NB15 raw CSVs in `data/raw/`):
   ```bash
   cp .env.example .env
   psql "$DW_DSN" -f sql/01_ddl.sql
   psql "$DW_DSN" -f sql/02_seed_dimensions.sql
   DW_DSN="postgresql://dw_user:dw_password@localhost:5432/unsw_nb15" python -m etl.run_etl
   psql "$DW_DSN" -f sql/03_load_dw.sql
   psql "$DW_DSN" -f sql/04_mart.sql
   psql "$DW_DSN" -f sql/05_readonly_role.sql
   psql "$DW_DSN" -f sql/06_reconcile.sql
   ```

3. **Train 3-layer ML models & score back into `dw.fact_detection`**:
   ```bash
   python -m pip install -r ml/requirements.txt
   DW_DSN="postgresql://dw_user:dw_password@localhost:5432/unsw_nb15" python -m ml.run_pipeline --variant both --score
   ```
   Generates `models/*.joblib` and `reports/ml_evaluation.json`.

4. **Run FastAPI backend** (read-only role `soc_api_ro`):
   ```bash
   DW_API_DW_DSN="postgresql://soc_api_ro:soc_api_readonly_change_me@localhost:5432/unsw_nb15" \
     python -m uvicorn backend.app.main:app --reload --port 8091
   ```
   OpenAPI docs: `http://localhost:8091/docs`

5. **Run React SOC Dashboard**:
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   Routes: `/overview`, `/sources-targets`, `/investigation`, `/detection-performance`

6. **Run Tests**:
   ```bash
   python -m pytest
   ```

## Citation

1. Moustafa, Nour, and Jill Slay. "UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)." *MilCIS*, 2015.
2. Moustafa, Nour, and Jill Slay. "The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset." *Information Security Journal*, 2016.
