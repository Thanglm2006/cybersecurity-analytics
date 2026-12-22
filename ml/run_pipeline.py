from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from ml.config import MLConfig, get_config
from ml.features import load_features_from_csv, load_features_from_postgres, split_by_capture_session, split_time_based
from ml.score import score_to_warehouse
from ml.train_anomaly import train_anomaly_models
from ml.train_binary import train_binary_models
from ml.train_multiclass import train_multiclass_models


def run_pipeline(
    config: MLConfig,
    *,
    csv_path: Path | None = None,
    variants: tuple[str, ...] = ("full", "no_ttl"),
    write_scores: bool = False,
) -> dict:
    if csv_path is not None:
        df = load_features_from_csv(csv_path)
        source = str(csv_path)
    elif config.dsn:
        df = load_features_from_postgres(config.dsn, limit=config.sample_limit)
        source = "mart.v_flow_features"
    else:
        raise RuntimeError("Provide either --csv <path> or DW_DSN to load training data")

    split = split_time_based(df)
    session_split = split_by_capture_session(df)

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "rows_after_dedup": int(len(df)),
        "split_sizes": {
            "train": int(len(split.train)),
            "val": int(len(split.val)),
            "test": int(len(split.test)),
        },
        "variants": {},
        "cross_session_generalization": None,
    }

    for variant in variants:
        report["variants"][variant] = {
            "binary": train_binary_models(split, config, variant=variant, save_artifact=True),
            "multiclass": train_multiclass_models(split, config, variant=variant, save_artifact=True),
            "anomaly": train_anomaly_models(split, config, variant=variant, save_artifact=True),
        }

    if session_split is not None:
        report["cross_session_generalization"] = {
            "full": train_binary_models(session_split, config, variant="full", save_artifact=False),
            "no_ttl": train_binary_models(session_split, config, variant="no_ttl", save_artifact=False),
        }

    config.reports_dir.mkdir(parents=True, exist_ok=True)
    out_path = config.reports_dir / "ml_evaluation.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if write_scores:
        scored_count = score_to_warehouse(config, variant="full")
        report["warehouse_scored_rows"] = scored_count

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 3-layer UNSW-NB15 ML pipeline")
    parser.add_argument("--csv", type=Path, default=None, help="Optional CSV feature file instead of PostgreSQL")
    parser.add_argument("--dsn", type=str, default=None, help="PostgreSQL DSN (defaults to DW_DSN env)")
    parser.add_argument("--score", action="store_true", help="Batch score back into dw.fact_detection")
    parser.add_argument("--variant", choices=["full", "no_ttl", "both"], default="both")
    args = parser.parse_args()

    base = get_config()
    config = MLConfig(
        dsn=args.dsn or base.dsn,
        models_dir=base.models_dir,
        reports_dir=base.reports_dir,
        random_state=base.random_state,
        target_fpr=base.target_fpr,
        sample_limit=base.sample_limit,
    )
    variants = ("full", "no_ttl") if args.variant == "both" else (args.variant,)
    report = run_pipeline(config, csv_path=args.csv, variants=variants, write_scores=args.score)
    print(f"Saved ML evaluation report to {config.reports_dir / 'ml_evaluation.json'} (rows={report['rows_after_dedup']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
