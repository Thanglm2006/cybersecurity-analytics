from __future__ import annotations

import math
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from ml.config import ATTACK_SEVERITY, MLConfig
from ml.features import add_derived_features, load_features_from_postgres


def compute_priority(attack_score: float, predicted_attack_key: int | None, asset_weight: float = 1.0) -> int:
    severity = ATTACK_SEVERITY.get(int(predicted_attack_key), 2) if predicted_attack_key is not None else 2
    raw = attack_score * severity * asset_weight
    return max(1, min(4, int(math.ceil(raw))))


def score_dataframe(
    df: pd.DataFrame,
    *,
    binary_bundle: dict,
    multiclass_bundle: dict | None = None,
    anomaly_bundle: dict | None = None,
    asset_weight: float = 1.0,
) -> pd.DataFrame:
    """Apply the 3-layer detection cascade to a flow dataframe."""
    enriched = add_derived_features(df)

    b_scores = binary_bundle["pipeline"].predict_proba(enriched[binary_bundle["feature_cols"]])[:, 1]
    b_threshold = float(binary_bundle["threshold"])
    b_alert = b_scores >= b_threshold

    predicted_keys: list[int | None] = [None] * len(enriched)
    if multiclass_bundle is not None and b_alert.any():
        m_preds = multiclass_bundle["pipeline"].predict(enriched.loc[b_alert, multiclass_bundle["feature_cols"]])
        for idx, pred in zip(np.flatnonzero(b_alert), m_preds):
            predicted_keys[int(idx)] = int(pred)

    anomaly_scores = np.zeros(len(enriched), dtype=float)
    a_alert = np.zeros(len(enriched), dtype=bool)
    if anomaly_bundle is not None:
        anomaly_scores = -anomaly_bundle["pipeline"].decision_function(enriched[anomaly_bundle["feature_cols"]])
        a_threshold = float(anomaly_bundle["threshold"])
        a_alert = (~b_alert) & (anomaly_scores >= a_threshold)

    is_alert = b_alert | a_alert
    priorities = [
        compute_priority(float(score), pred_key, asset_weight=asset_weight) if alert else 0
        for score, pred_key, alert in zip(b_scores, predicted_keys, is_alert)
    ]

    return pd.DataFrame(
        {
            "flow_id": enriched["flow_id"].astype("int64"),
            "attack_score": np.round(b_scores, 6),
            "anomaly_score": np.round(anomaly_scores, 6),
            "predicted_attack_key": pd.Series(predicted_keys, dtype="Int64"),
            "is_alert": is_alert.astype(bool),
            "priority": np.asarray(priorities, dtype="int16"),
        }
    )


def _upsert_model(cursor, bundle: dict) -> int:
    cursor.execute(
        """
        INSERT INTO dw.dim_model (name, version, task, trained_at, threshold)
        VALUES (%s, %s, %s, now(), %s)
        ON CONFLICT (name, version) DO UPDATE
          SET threshold = EXCLUDED.threshold,
              trained_at = now()
        RETURNING model_key
        """,
        (bundle["name"], bundle["version"], bundle["task"], float(bundle.get("threshold", 0.5))),
    )
    return int(cursor.fetchone()[0])


def score_to_warehouse(config: MLConfig, variant: str = "full") -> int:
    if not config.dsn:
        raise RuntimeError("DW_DSN is required to score into PostgreSQL")
    import psycopg

    binary_bundle = joblib.load(config.models_dir / f"binary_{variant}.joblib")
    mc_path = config.models_dir / f"multiclass_{variant}.joblib"
    an_path = config.models_dir / f"anomaly_{variant}.joblib"
    multiclass_bundle = joblib.load(mc_path) if mc_path.exists() else None
    anomaly_bundle = joblib.load(an_path) if an_path.exists() else None

    df = load_features_from_postgres(config.dsn, limit=config.sample_limit)
    scored = score_dataframe(
        df,
        binary_bundle=binary_bundle,
        multiclass_bundle=multiclass_bundle,
        anomaly_bundle=anomaly_bundle,
    )

    with psycopg.connect(config.dsn) as conn:
        with conn.cursor() as cur:
            model_key = _upsert_model(cur, binary_bundle)
            if multiclass_bundle is not None:
                _upsert_model(cur, multiclass_bundle)
            if anomaly_bundle is not None:
                _upsert_model(cur, anomaly_bundle)
            rows = [
                (
                    int(r.flow_id),
                    model_key,
                    float(r.attack_score),
                    float(r.anomaly_score),
                    None if pd.isna(r.predicted_attack_key) else int(r.predicted_attack_key),
                    bool(r.is_alert),
                    int(r.priority),
                )
                for r in scored.itertuples(index=False)
            ]
            cur.executemany(
                """
                INSERT INTO dw.fact_detection (
                  flow_id, model_key, attack_score, anomaly_score,
                  predicted_attack_key, is_alert, priority
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (flow_id, model_key) DO UPDATE SET
                  scored_at = now(),
                  attack_score = EXCLUDED.attack_score,
                  anomaly_score = EXCLUDED.anomaly_score,
                  predicted_attack_key = EXCLUDED.predicted_attack_key,
                  is_alert = EXCLUDED.is_alert,
                  priority = EXCLUDED.priority
                """,
                rows,
            )
        conn.commit()
    return len(scored)
