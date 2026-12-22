-- Incident Response triage state schema (keeps dw.* facts 100% immutable)
CREATE SCHEMA IF NOT EXISTS soc;

CREATE TABLE IF NOT EXISTS soc.incident_response (
  incident_key text PRIMARY KEY,
  src_ip text NOT NULL,
  dst_ip text NOT NULL,
  attack_cat text NOT NULL,
  window_5m timestamptz NOT NULL,
  status text NOT NULL DEFAULT 'new'
    CHECK (status IN ('new', 'investigating', 'contained', 'resolved', 'false_positive')),
  asset_weight double precision NOT NULL DEFAULT 1.0
    CHECK (asset_weight BETWEEN 0.5 AND 5.0),
  assigned_to text,
  notes text,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ix_incident_response_status ON soc.incident_response (status, updated_at DESC);

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'soc_api_ro') THEN
    GRANT USAGE ON SCHEMA soc TO soc_api_ro;
    GRANT SELECT, INSERT, UPDATE ON soc.incident_response TO soc_api_ro;
  END IF;
END
$$;
