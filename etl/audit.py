from __future__ import annotations

import json
from pathlib import Path

from .config import get_config
from .extract import canonical_columns, raw_paths


def count_lines(path: Path) -> int:
    with path.open("rb") as handle:
        return sum(1 for _ in handle)


def audit() -> dict:
    config = get_config()
    files = {path.name: count_lines(path) for path in raw_paths(config)}
    training = config.raw_dir / "UNSW_NB15_training-set.csv"
    testing = config.raw_dir / "UNSW_NB15_testing-set.csv"
    result = {
        "feature_columns": len(canonical_columns(config.feature_file)),
        "raw_files": files,
        "raw_records": sum(files.values()),
        "training_records": count_lines(training) - 1 if training.exists() else None,
        "testing_records": count_lines(testing) - 1 if testing.exists() else None,
        "events_total_expected": 2_540_044,
        "known_record_difference": sum(files.values()) - 2_540_044,
    }
    return result


if __name__ == "__main__":
    print(json.dumps(audit(), indent=2))
