from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


@dataclass(frozen=True)
class ETLConfig:
    raw_dir: Path = ROOT / "data" / "raw"
    metadata_dir: Path = ROOT / "data" / "metadata"
    chunk_size: int = 100_000
    dsn: str | None = os.getenv("DW_DSN")

    @property
    def feature_file(self) -> Path:
        preferred = self.metadata_dir / "NUSW-NB15_features.csv"
        return preferred if preferred.exists() else self.raw_dir / "NUSW-NB15_features.csv"

    @property
    def event_file(self) -> Path:
        preferred = self.metadata_dir / "UNSW-NB15_LIST_EVENTS.csv"
        return preferred if preferred.exists() else self.raw_dir / "UNSW-NB15_LIST_EVENTS.csv"


def get_config() -> ETLConfig:
    return ETLConfig(
        raw_dir=Path(os.getenv("UNSW_RAW_DIR", str(ROOT / "data" / "raw"))),
        metadata_dir=Path(os.getenv("UNSW_METADATA_DIR", str(ROOT / "data" / "metadata"))),
        chunk_size=int(os.getenv("ETL_CHUNK_SIZE", "100000")),
        dsn=os.getenv("DW_DSN"),
    )
