from __future__ import annotations

import pandas as pd

from .config import get_config


def load_reference_events() -> int:
    config = get_config()
    if not config.dsn:
        raise RuntimeError("DW_DSN is required to load dw.ref_attack_event")
    if not config.event_file.exists():
        raise FileNotFoundError(f"Missing event metadata file: {config.event_file}")

    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError("Install psycopg[binary] before loading events") from exc

    df = pd.read_csv(config.event_file, encoding="cp1252")
    df.columns = [str(c).strip().lower() for c in df.columns]
    df = df.dropna(subset=["attack category"]).copy()
    df["attack_cat"] = df["attack category"].astype(str).str.strip()
    df["subcategory"] = df["attack subcategory"].fillna("").astype(str).str.strip()
    df["number_of_events"] = pd.to_numeric(df["number of events"], errors="coerce").fillna(0).astype("int64")
    df = df[~df["attack_cat"].str.lower().isin({"total", ""})]

    rows = list(df[["attack_cat", "subcategory", "number_of_events"]].itertuples(index=False, name=None))
    with psycopg.connect(config.dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("TRUNCATE dw.ref_attack_event")
            cur.executemany(
                "INSERT INTO dw.ref_attack_event (attack_cat, subcategory, number_of_events) VALUES (%s, %s, %s)",
                rows,
            )
        conn.commit()
    print(f"    [REF] Loaded {len(rows)} rows into dw.ref_attack_event from {config.event_file.name}.", flush=True)
    return len(rows)


if __name__ == "__main__":
    load_reference_events()
