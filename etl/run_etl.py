from __future__ import annotations

import time

from .config import get_config
from .extract import iter_raw_chunks
from .load import copy_frame, iter_transformed


def run() -> int:
    config = get_config()
    if not config.dsn:
        raise RuntimeError("DW_DSN is required to run the PostgreSQL ETL")
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError("Install psycopg[binary] before running ETL") from exc

    started = time.perf_counter()
    total_rows = 0
    with psycopg.connect(config.dsn) as connection:
        with connection.cursor() as cursor:
            # A rerun replaces the complete warehouse snapshot; CASCADE clears facts
            # that reference staging before the new flow_id set is loaded.
            print("    [ETL] Truncating stg.flow_clean CASCADE...", flush=True)
            cursor.execute("TRUNCATE stg.flow_clean CASCADE")
        for idx, frame in enumerate(iter_transformed(iter_raw_chunks(config)), start=1):
            copy_frame(connection, frame, "stg.flow_clean")
            total_rows += len(frame)
            elapsed = time.perf_counter() - started
            print(f"    [ETL] Chunk {idx}: +{len(frame):,} rows (total: {total_rows:,}, {elapsed:.1f}s)", flush=True)
        connection.commit()
    print(f"    [ETL] Done! Committed {total_rows:,} rows in {time.perf_counter() - started:.1f}s.", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
