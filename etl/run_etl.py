from __future__ import annotations

import os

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

    with psycopg.connect(config.dsn) as connection:
        with connection.cursor() as cursor:
            # A rerun replaces the complete warehouse snapshot; CASCADE clears facts
            # that reference staging before the new flow_id set is loaded.
            cursor.execute("TRUNCATE stg.flow_clean CASCADE")
        for frame in iter_transformed(iter_raw_chunks(config)):
            copy_frame(connection, frame, "stg.flow_clean")
        connection.commit()
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
