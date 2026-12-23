from __future__ import annotations

from pathlib import Path

import pandas as pd


def canonical_columns(metadata_path: str | Path = "data/metadata/NUSW-NB15_features.csv") -> list[str]:
    """Read the official 49-column schema and normalize names for Python/SQL."""
    metadata = pd.read_csv(metadata_path, encoding="cp1252")
    columns = [str(value).strip().lower().replace(" ", "") for value in metadata["Name"]]
    if len(columns) != 49:
        raise ValueError(f"Expected 49 canonical raw columns; metadata defines {len(columns)}")
    aliases = {"sload": "sload", "dload": "dload", "spkts": "spkts", "dpkts": "dpkts"}
    return [aliases.get(name, name) for name in columns]


def extract_raw_files(data_dir: str | Path = "data/raw", metadata_path: str | Path = "data/metadata/NUSW-NB15_features.csv") -> pd.DataFrame:
    root = Path(data_dir)
    columns = canonical_columns(metadata_path)
    frames = []
    for session, path in enumerate((root / f"UNSW-NB15_{i}.csv" for i in range(1, 5)), 1):
        if not path.exists():
            raise FileNotFoundError(path)
        frame = pd.read_csv(path, header=None, names=columns, dtype=str, keep_default_na=False, encoding="utf-8-sig", low_memory=False)
        if frame.shape[1] != len(columns):
            raise ValueError(f"{path} has {frame.shape[1]} columns; expected {len(columns)}")
        frame["capture_session"] = session
        frames.append(frame)
    return pd.concat(frames, ignore_index=True)
