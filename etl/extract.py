from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pandas as pd

from .config import ETLConfig


def canonical_columns(feature_file: Path) -> list[str]:
    features = pd.read_csv(feature_file, encoding="cp1252")
    if "Name" not in features.columns:
        raise ValueError(f"Feature metadata has no Name column: {feature_file}")
    columns = [str(value).replace(" ", "").strip().lower() for value in features["Name"]]
    if len(columns) != 49 or len(set(columns)) != 49:
        raise ValueError(f"Expected 49 unique columns, got {len(columns)}")
    return columns


def raw_paths(config: ETLConfig) -> list[Path]:
    paths = [config.raw_dir / f"UNSW-NB15_{index}.csv" for index in range(1, 5)]
    missing = [path for path in paths if not path.exists()]
    if missing:
        raise FileNotFoundError("Missing raw files: " + ", ".join(map(str, missing)))
    return paths


def iter_raw_chunks(config: ETLConfig | None = None) -> Iterator[pd.DataFrame]:
    config = config or ETLConfig()
    columns = canonical_columns(config.feature_file)
    for path in raw_paths(config):
        yield from pd.read_csv(
            path,
            header=None,
            names=columns,
            dtype=str,
            keep_default_na=False,
            encoding="utf-8-sig",
            chunksize=config.chunk_size,
        )
