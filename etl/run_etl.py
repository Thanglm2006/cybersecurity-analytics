from __future__ import annotations

import os
from pathlib import Path

import pandas as pd

from etl.extract import extract_raw_files
from etl.transform import transform_frame


def _time_range(frame: pd.DataFrame) -> tuple[str | None, str | None]:
    if frame.empty or "start_ts" not in frame:
        return None, None
    values = pd.to_numeric(frame["start_ts"], errors="coerce").dropna()
    if values.empty:
        return None, None
    bounds = pd.to_datetime([values.min(), values.max()], unit="s", utc=True)
    return bounds[0].isoformat(), bounds[1].isoformat()


def run(
    data_dir: Path = Path("data/raw"),
    output_dir: Path | None = None,
    *,
    train_frac: float = 0.70,
    validation_frac: float = 0.15,
) -> dict[str, int | str | None]:
    """Build full-feature, chronologically ordered train/validation/test CSVs.

    The raw UNSW-NB15 capture files contain Stime/Ltime. Splits are contiguous
    chronological ranges of flows; no random shuffle is performed. The full
    feature table and each split preserve every canonical raw field plus ETL
    metadata. `sequence_index` expresses the sorted event order explicitly.
    """
    if not 0 < train_frac < 1 or not 0 <= validation_frac < 1:
        raise ValueError("train_frac must be in (0, 1), validation_frac in [0, 1)")
    if train_frac + validation_frac >= 1:
        raise ValueError("train_frac + validation_frac must be less than 1")

    output_dir = output_dir or Path("data/processed")
    raw = extract_raw_files(data_dir)
    clean = transform_frame(raw, seen=set())
    if "start_ts" not in clean:
        raise ValueError("Raw data must contain Stime so chronological splits can be built")

    clean["start_ts"] = pd.to_numeric(clean["start_ts"], errors="coerce")
    clean["end_ts"] = pd.to_numeric(clean["end_ts"], errors="coerce")
    invalid_timestamp_rows = int(clean["start_ts"].isna().sum())
    clean = clean.dropna(subset=["start_ts"]).copy()
    if clean.empty:
        raise ValueError("No rows with valid Stime timestamps were found")

    # Timestamp is the primary ordering key; flow_id preserves stable source
    # order for equal timestamps. Ltime is retained as a feature and audit field.
    ordered = clean.sort_values(["start_ts", "flow_id"], kind="stable").reset_index(drop=True)
    ordered["sequence_index"] = range(len(ordered))

    n_rows = len(ordered)
    train_end = int(n_rows * train_frac)
    validation_end = int(n_rows * (train_frac + validation_frac))
    if train_end < 1 or validation_end <= train_end or validation_end >= n_rows:
        raise ValueError(f"Not enough valid rows for requested splits: {n_rows}")

    train = ordered.iloc[:train_end].copy()
    validation = ordered.iloc[train_end:validation_end].copy()
    test = ordered.iloc[validation_end:].copy()

    output_dir.mkdir(parents=True, exist_ok=True)
    # One full flow-level table (all source features plus derived/audit columns).
    ordered.to_csv(output_dir / "UNSW_NB15_features.csv", index=False)
    train.to_csv(output_dir / "UNSW_NB15_training-set.csv", index=False)
    validation.to_csv(output_dir / "UNSW_NB15_validation-set.csv", index=False)
    test.to_csv(output_dir / "UNSW_NB15_testing-set.csv", index=False)

    train_min, train_max = _time_range(train)
    val_min, val_max = _time_range(validation)
    test_min, test_max = _time_range(test)
    return {
        "raw_rows": int(len(raw)),
        "invalid_timestamp_rows_dropped": invalid_timestamp_rows,
        "duplicate_rows": int(ordered["is_duplicate"].sum()),
        "feature_rows": int(n_rows),
        "training_rows": int(len(train)),
        "validation_rows": int(len(validation)),
        "testing_rows": int(len(test)),
        "feature_count": int(len(ordered.columns)),
        "training_time_range": f"{train_min} .. {train_max}",
        "validation_time_range": f"{val_min} .. {val_max}",
        "testing_time_range": f"{test_min} .. {test_max}",
    }


def main() -> None:
    data_dir = Path(os.getenv("UNSW_RAW_DIR", "data/raw"))
    output_dir = Path(os.getenv("UNSW_OUTPUT_DIR", "data/processed"))
    result = run(data_dir, output_dir)
    print("ETL complete:", ", ".join(f"{key}={value}" for key, value in result.items()))


if __name__ == "__main__":
    main()
