from __future__ import annotations

from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline
from sklearn.tree import DecisionTreeClassifier

from ml.config import ATTACK_KEY_TO_NAME, MLConfig
from ml.evaluate import evaluate_multiclass
from ml.features import (
    FeatureVariant,
    TimeSplit,
    add_derived_features,
    build_preprocessor,
    select_feature_columns,
)


def _try_build_lightgbm_multiclass(random_state: int):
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


def train_multiclass_models(
    split: TimeSplit,
    config: MLConfig,
    *,
    variant: FeatureVariant = "full",
    save_artifact: bool = True,
) -> dict[str, Any]:
    train_df = add_derived_features(split.train)
    test_df = add_derived_features(split.test)

    train_attacks = train_df[(train_df["label"] == 1) & train_df["attack_key"].notna()].copy()
    test_attacks = test_df[(test_df["label"] == 1) & test_df["attack_key"].notna()].copy()
    if len(train_attacks) < 5 or len(test_attacks) < 2:
        return {"variant": variant, "skipped": True, "reason": "Insufficient attack rows for multiclass training"}

    numeric_cols, categorical_cols = select_feature_columns(train_attacks, variant=variant)
    feature_cols = numeric_cols + categorical_cols

    X_train = train_attacks[feature_cols]
    y_train = train_attacks["attack_key"].astype(int).to_numpy()
    X_test = test_attacks[feature_cols]
    y_test = test_attacks["attack_key"].astype(int).to_numpy()

    candidates: list[tuple[str, Any]] = [
        ("decision_tree", DecisionTreeClassifier(max_depth=14, class_weight="balanced", random_state=config.random_state)),
        (
            "random_forest",
            RandomForestClassifier(
                n_estimators=150,
                max_depth=18,
                class_weight="balanced_subsample",
                random_state=config.random_state,
                n_jobs=-1,
            ),
        ),
    ]
    lgbm = _try_build_lightgbm_multiclass(config.random_state)
    if lgbm is not None:
        candidates.append(("lightgbm", lgbm))

    results: dict[str, Any] = {}
    best_name = None
    best_macro_f1 = -1.0
    best_bundle = None

    for name, model in candidates:
        pipeline = Pipeline(
            [
                ("preprocess", build_preprocessor(numeric_cols, categorical_cols, scale_linear=False)),
                ("model", model),
            ]
        )
        pipeline.fit(X_train, y_train)
        y_pred = pipeline.predict(X_test)
        metrics = evaluate_multiclass(y_test, y_pred, ATTACK_KEY_TO_NAME)
        results[name] = metrics

        if metrics["macro_f1"] >= best_macro_f1:
            best_macro_f1 = metrics["macro_f1"]
            best_name = name
            best_bundle = {
                "name": f"multiclass_{name}_{variant}",
                "version": "1.0.0",
                "task": "multiclass",
                "variant": variant,
                "feature_cols": feature_cols,
                "pipeline": pipeline,
                "metrics": metrics,
            }

    if save_artifact and best_bundle is not None:
        config.models_dir.mkdir(parents=True, exist_ok=True)
        joblib.dump(best_bundle, config.models_dir / f"multiclass_{variant}.joblib")

    return {
        "variant": variant,
        "split_strategy": split.strategy,
        "best_model": best_name,
        "models": results,
        "artifact_path": str(config.models_dir / f"multiclass_{variant}.joblib") if save_artifact else None,
    }
