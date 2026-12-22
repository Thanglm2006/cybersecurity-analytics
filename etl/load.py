from __future__ import annotations

from collections.abc import Iterable

import pandas as pd


def copy_frame(connection, frame: pd.DataFrame, table: str) -> None:
    """COPY a transformed frame using psycopg 3 with vectorized CSV serialization."""
    columns = ",".join(f'"{column}"' for column in frame.columns)
    payload = frame.to_csv(
        index=False,
        header=False,
        na_rep="",
        date_format="%Y-%m-%dT%H:%M:%S+00:00",
    )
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
