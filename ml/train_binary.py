from __future__ import annotations

from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from ml.config import MLConfig
from ml.evaluate import evaluate_binary, select_threshold_cost_aware, top_feature_importance
from ml.features import (
    FeatureVariant,
    TimeSplit,
    add_derived_features,
    build_preprocessor,
    compute_span_hours,
    select_feature_columns,
)


def _try_build_lightgbm(random_state: int):
    try:
        from lightgbm import LGBMClassifier

        return LGBMClassifier(
            n_estimators=250,
            learning_rate=0.05,
            num_leaves=31,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1,
            verbose=-1,
        )
    except ImportError:
        return None


def train_binary_models(
    split: TimeSplit,
    config: MLConfig,
    *,
    variant: FeatureVariant = "full",
    save_artifact: bool = True,
) -> dict[str, Any]:
    train_df = add_derived_features(split.train)
    val_df = add_derived_features(split.val)
    test_df = add_derived_features(split.test)

    numeric_cols, categorical_cols = select_feature_columns(train_df, variant=variant)
    feature_cols = numeric_cols + categorical_cols

    X_train, y_train = train_df[feature_cols], train_df["label"].astype(int).to_numpy()
    X_val, y_val = val_df[feature_cols], val_df["label"].astype(int).to_numpy()
    X_test, y_test = test_df[feature_cols], test_df["label"].astype(int).to_numpy()
    test_hours = compute_span_hours(test_df)

    candidates: list[tuple[str, Any, bool]] = [
        (
            "logistic_regression",
            LogisticRegression(max_iter=500, class_weight="balanced", random_state=config.random_state),
            True,
        ),
        (
            "random_forest",
            RandomForestClassifier(
                n_estimators=150,
                max_depth=16,
                class_weight="balanced_subsample",
                random_state=config.random_state,
                n_jobs=-1,
            ),
            False,
        ),
    ]
    lgbm = _try_build_lightgbm(config.random_state)
    if lgbm is not None:
        candidates.append(("lightgbm", lgbm, False))

    results: dict[str, Any] = {}
    best_name = None
    best_pr_auc = -1.0
    best_bundle = None

    for name, model, scale_linear in candidates:
        pipeline = Pipeline(
            [
                ("preprocess", build_preprocessor(numeric_cols, categorical_cols, scale_linear=scale_linear)),
                ("model", model),
            ]
        )
        pipeline.fit(X_train, y_train)
        val_scores = pipeline.predict_proba(X_val)[:, 1]
        threshold = select_threshold_cost_aware(y_val, val_scores, beta=2.0, max_fpr=config.target_fpr)
        test_scores = pipeline.predict_proba(X_test)[:, 1]
        metrics = evaluate_binary(y_test, test_scores, threshold=threshold, span_hours=test_hours)
        metrics["top_features"] = top_feature_importance(pipeline, top_k=12)
        results[name] = metrics

        if metrics["pr_auc"] >= best_pr_auc:
            best_pr_auc = metrics["pr_auc"]
            best_name = name
            best_bundle = {
                "name": f"binary_{name}_{variant}",
                "version": "1.0.0",
                "task": "binary",
                "variant": variant,
                "feature_cols": feature_cols,
                "threshold": threshold,
                "pipeline": pipeline,
                "metrics": metrics,
            }

    if save_artifact and best_bundle is not None:
        config.models_dir.mkdir(parents=True, exist_ok=True)
        joblib.dump(best_bundle, config.models_dir / f"binary_{variant}.joblib")

    return {
        "variant": variant,
        "split_strategy": split.strategy,
        "feature_count": len(feature_cols),
        "best_model": best_name,
        "models": results,
        "artifact_path": str(config.models_dir / f"binary_{variant}.joblib") if save_artifact else None,
    }
