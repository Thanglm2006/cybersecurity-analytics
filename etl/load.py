from __future__ import annotations

import io
from collections.abc import Iterable

import pandas as pd


def _csv_value(value):
    if pd.isna(value):
        return ""
    if isinstance(value, pd.Timestamp):
        return value.isoformat()
    return value


def copy_frame(connection, frame: pd.DataFrame, table: str) -> None:
    """COPY a transformed frame using psycopg 3; psycopg is imported by the caller."""
    columns = ",".join(f'"{column}"' for column in frame.columns)
    payload = frame.map(_csv_value).to_csv(index=False, header=False)
    with connection.cursor() as cursor:
        with cursor.copy(f"COPY {table} ({columns}) FROM STDIN WITH (FORMAT csv)") as copy:
            copy.write(payload)


def iter_transformed(chunks: Iterable[pd.DataFrame]):
    from .transform import transform_frame

    seen: set[int] = set()
    offset = 0
    for chunk in chunks:
        output = transform_frame(chunk, seen=seen, offset=offset)
        offset += len(output)
        yield output
