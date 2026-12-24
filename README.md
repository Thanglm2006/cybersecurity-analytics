# UNSW-NB15 Cybersecurity Analytics & SOC Data Warehouse

End-to-end cybersecurity analytics platform built on the **UNSW-NB15** dataset:

`CSV -> pandas ETL -> PostgreSQL (stg -> dw -> mart) -> FastAPI read-only API -> React SOC Dashboard`  
`raw flow sequences -> Temporal TCN -> dw.fact_temporal_detection -> mart TCN metrics and alert queue`

Official dataset source: [The UNSW-NB15 Dataset - UNSW Research](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

## Architecture Overview

| Layer | Folder | Purpose |
|---|---|---|
| Raw & Metadata | `data/` | Metadata CSVs committed in `data/metadata/`; large raw CSVs in `data/raw/` (gitignored) |
| Warehouse SQL | `sql/` | DDL, seed dimensions, DW load, SOC/Temporal TCN `mart` views, read-only API role (`soc_api_ro`), reconciliation gates |
| Batch ETL | `etl/` | Chunked pandas extract, cleaning, port hex parsing, duplicate flagging, PostgreSQL `COPY` load |
| Temporal TCN | `ml/`, `models/` | Evaluate the saved temporal TCN on raw captures and batch-write per-flow window predictions to `dw.fact_temporal_detection` |
| Backend API | `backend/` | Read-only warehouse endpoints plus Temporal TCN sample/upload inference endpoints, OpenAPI `/docs`, request logging, CORS allowlist |
| SOC Dashboard | `frontend/` | React + Vite + ECharts + TanStack Query/Table + Zod, 12 dashboard pages with URL-synced filters |
| Tests & Reports | `tests/`, `reports/` | ETL transform and API contract tests, audit and reconciliation JSON reports |

## Warehouse Data Model

The `dw` schema uses a **galaxy schema (fact constellation)**: several fact tables share
the flow identity and common analytical dimensions. It is not a single fact surrounded
by dimensions.

```mermaid
flowchart LR
  subgraph Dimensions
    date[dim_date]
    time[dim_time]
    host[dim_host]
    proto[dim_protocol]
    service[dim_service]
    state[dim_state]
    category[dim_attack_category]
  end

  subgraph Facts
    connection[fact_connection<br/>one row per flow]
    traffic[fact_traffic_volume<br/>one row per flow]
    transport[fact_transport_behavior<br/>one row per flow]
    app[fact_app_activity<br/>one row per applicable flow]
    threat[fact_threat_context<br/>one row per flow]
    security[fact_security_event<br/>one row per labeled attack flow]
    detection[fact_temporal_detection<br/>one row per flow x model version]
  end

  date --> connection
  time --> connection
  host --> connection
  proto --> connection
  service --> connection
  state --> connection
  connection ---|flow_id| traffic
  connection ---|flow_id| transport
  connection ---|flow_id| app
  connection ---|flow_id| threat
  connection ---|flow_id| security
  connection ---|flow_id| detection
  category --> security
  category --> detection
```

`fact_connection` is the central flow record. The other flow facts split traffic,
transport, application, threat-context, ground-truth security-event, and Temporal TCN
predictions into related tables. `fact_app_activity` and `fact_security_event` are sparse.
`fact_temporal_detection` stores one prediction per `flow_id` and model version. Each
prediction uses a trailing sequence of flows ending at that flow. The `mart` views and
materialized views join or aggregate these facts for the dashboard.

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
   psql "$DW_DSN" -f sql/07_deep_security_mart.sql
   psql "$DW_DSN" -f sql/09_olap_and_analytics.sql
   psql "$DW_DSN" -f sql/11_dashboard_v2.sql
   psql "$DW_DSN" -f sql/05_readonly_role.sql
   psql "$DW_DSN" -f sql/08_incident_response.sql
   DW_DSN="$DW_DSN" python -m etl.load_events
   psql "$DW_DSN" -f sql/06_reconcile.sql
   ```

3. **Score the saved Temporal TCN into the warehouse** (pass raw files in the same order used by ETL):
   ```bash
   python -m pip install -r ml/requirements.txt
   DW_DSN="postgresql://dw_user:dw_password@localhost:5432/unsw_nb15" \
     python -m ml.evaluate_raw_capture data/raw/UNSW-NB15_1.csv data/raw/UNSW-NB15_2.csv \
       data/raw/UNSW-NB15_3.csv data/raw/UNSW-NB15_4.csv --score-to-warehouse
   ```
   Writes flow-level TCN predictions to `dw.fact_temporal_detection` and an evaluation report under `reports/`.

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
   Routes include `/temporal-tcn` for direct sample/upload inference and `/detection-performance` for warehouse-scored flows.

6. **Run Tests**:
   ```bash
   python -m pytest
   ```

## Citation

1. Moustafa, Nour, and Jill Slay. "UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)." *MilCIS*, 2015.
2. Moustafa, Nour, and Jill Slay. "The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset." *Information Security Journal*, 2016.
