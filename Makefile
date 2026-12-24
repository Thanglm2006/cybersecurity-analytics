DW_DSN ?= postgresql://dw_user:dw_password@localhost:5432/unsw_nb15
DW_API_DW_DSN ?= postgresql://soc_api_ro:soc_api_readonly_change_me@localhost:5432/unsw_nb15

.PHONY: db-up db-down schema etl mart role reconcile tcn api frontend-install frontend-build frontend-dev test

db-up:
	docker compose -f infra/docker-compose.yml up -d

db-down:
	docker compose -f infra/docker-compose.yml down

schema:
	psql "$(DW_DSN)" -f sql/01_ddl.sql
	psql "$(DW_DSN)" -f sql/02_seed_dimensions.sql

etl:
	DW_DSN="$(DW_DSN)" python -m etl.run_etl
	psql "$(DW_DSN)" -f sql/03_load_dw.sql

mart:
	psql "$(DW_DSN)" -f sql/04_mart.sql
	psql "$(DW_DSN)" -f sql/07_deep_security_mart.sql
	psql "$(DW_DSN)" -f sql/09_olap_and_analytics.sql

role:
	psql "$(DW_DSN)" -f sql/05_readonly_role.sql

reconcile:
	psql "$(DW_DSN)" -f sql/06_reconcile.sql

tcn:
	DW_DSN="$(DW_DSN)" python -m ml.evaluate_raw_capture data/raw/UNSW-NB15_1.csv data/raw/UNSW-NB15_2.csv data/raw/UNSW-NB15_3.csv data/raw/UNSW-NB15_4.csv --score-to-warehouse

api:
	DW_API_DW_DSN="$(DW_API_DW_DSN)" python -m uvicorn backend.app.main:app --reload --port 8091

frontend-install:
	cd frontend && npm install

frontend-dev:
	cd frontend && npm run dev

frontend-build:
	cd frontend && npm run build

test:
	python -m pytest
