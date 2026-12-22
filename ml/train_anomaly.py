from __future__ import annotations

from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline

from ml.config import MLConfig
from ml.evaluate import evaluate_anomaly, select_threshold_for_max_fpr
from ml.features import (
    FeatureVariant,
    TimeSplit,
    add_derived_features,
    build_preprocessor,
    compute_span_hours,
    select_feature_columns,
)


def _zscore_anomaly_scores(X_train: np.ndarray, X_eval: np.ndarray) -> np.ndarray:
    mean = np.mean(X_train, axis=0)
    std = np.std(X_train, axis=0)
    std = np.where(std < 1e-6, 1.0, std)
    z = np.abs((X_eval - mean) / std)
    return np.mean(z, axis=1)


def train_anomaly_models(
    split: TimeSplit,
    config: MLConfig,
    *,
    variant: FeatureVariant = "full",
    save_artifact: bool = True,
) -> dict[str, Any]:
    train_df = add_derived_features(split.train)
    val_df = add_derived_features(split.val)
    test_df = add_derived_features(split.test)

    train_normal = train_df[train_df["label"] == 0].copy()
    if len(train_normal) < 5:
        return {"variant": variant, "skipped": True, "reason": "Insufficient normal rows for anomaly training"}

    numeric_cols, categorical_cols = select_feature_columns(train_normal, variant=variant)
    feature_cols = numeric_cols + categorical_cols

    X_train_normal = train_normal[feature_cols]
    X_val, y_val = val_df[feature_cols], val_df["label"].astype(int).to_numpy()
    X_test, y_test = test_df[feature_cols], test_df["label"].astype(int).to_numpy()
    test_hours = compute_span_hours(test_df)

    # Baseline: statistical z-score deviation from normal traffic
    z_preprocessor = build_preprocessor(numeric_cols, categorical_cols, scale_linear=True)
    Xt_train = z_preprocessor.fit_transform(X_train_normal)
    Xt_test = z_preprocessor.transform(X_test)
    z_scores = _zscore_anomaly_scores(Xt_train, Xt_test)
    z_metrics = evaluate_anomaly(y_test, z_scores, target_fpr=config.target_fpr, span_hours=test_hours)

    # Main: Isolation Forest trained strictly on normal traffic
    iso_pipeline = Pipeline(
        [
            ("preprocess", build_preprocessor(numeric_cols, categorical_cols, scale_linear=False)),
            (
                "model",
                IsolationForest(
                    n_estimators=200,
                    contamination="auto",
                    random_state=config.random_state,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    iso_pipeline.fit(X_train_normal)
    val_anomaly_scores = -iso_pipeline.decision_function(X_val)
    threshold = select_threshold_for_max_fpr(y_val, val_anomaly_scores, max_fpr=config.target_fpr)
    test_anomaly_scores = -iso_pipeline.decision_function(X_test)
    iso_metrics = evaluate_anomaly(y_test, test_anomaly_scores, target_fpr=config.target_fpr, span_hours=test_hours)
    iso_metrics["validation_threshold"] = round(threshold, 6)

    if save_artifact:
        config.models_dir.mkdir(parents=True, exist_ok=True)
        bundle = {
            "name": f"anomaly_isolation_forest_{variant}",
            "version": "1.0.0",
            "task": "anomaly",
            "variant": variant,
            "feature_cols": feature_cols,
            "threshold": threshold,
            "pipeline": iso_pipeline,
            "metrics": iso_metrics,
        }
        joblib.dump(bundle, config.models_dir / f"anomaly_{variant}.joblib")

    return {
        "variant": variant,
        "split_strategy": split.strategy,
        "best_model": "isolation_forest",
        "models": {
            "statistical_zscore": z_metrics,
            "isolation_forest": iso_metrics,
        },
        "artifact_path": str(config.models_dir / f"anomaly_{variant}.joblib") if save_artifact else None,
    }
