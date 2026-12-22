from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)


def select_threshold_for_max_fpr(
    y_true: np.ndarray,
    y_score: np.ndarray,
    max_fpr: float = 0.05,
) -> float:
    y_true = np.asarray(y_true, dtype=int)
    y_score = np.asarray(y_score, dtype=float)
    normal_scores = y_score[y_true == 0]
    if len(normal_scores) == 0:
        return 0.5
    quantile = max(0.0, min(1.0, 1.0 - max_fpr))
    return float(np.quantile(normal_scores, quantile))


def select_threshold_cost_aware(
    y_true: np.ndarray,
    y_score: np.ndarray,
    *,
    beta: float = 2.0,
    max_fpr: float = 0.05,
) -> float:
    """Choose a validation threshold favoring recall (F-beta) while bounding FPR."""
    y_true = np.asarray(y_true, dtype=int)
    y_score = np.asarray(y_score, dtype=float)
    if len(np.unique(y_true)) < 2:
        return 0.5

    precisions, recalls, thresholds = precision_recall_curve(y_true, y_score)
    if len(thresholds) == 0:
        return 0.5

    best_threshold = 0.5
    best_score = -1.0
    beta_sq = beta ** 2
    n_neg = max(int((y_true == 0).sum()), 1)

    for p, r, t in zip(precisions[:-1], recalls[:-1], thresholds):
        fp = int(((y_score >= t) & (y_true == 0)).sum())
        fpr = fp / n_neg
        if fpr > max_fpr:
            continue
        denom = (beta_sq * p) + r
        fbeta = ((1 + beta_sq) * p * r / denom) if denom > 0 else 0.0
        if fbeta > best_score:
            best_score = fbeta
            best_threshold = float(t)

    if best_score < 0:
        return select_threshold_for_max_fpr(y_true, y_score, max_fpr=max_fpr)
    return best_threshold


def evaluate_binary(
    y_true: np.ndarray,
    y_score: np.ndarray,
    threshold: float,
    *,
    span_hours: float = 1.0,
) -> dict[str, Any]:
    y_true = np.asarray(y_true, dtype=int)
    y_score = np.asarray(y_score, dtype=float)
    y_pred = (y_score >= threshold).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    pr_auc = float(average_precision_score(y_true, y_score)) if len(np.unique(y_true)) > 1 else 0.0
    roc_auc = float(roc_auc_score(y_true, y_score)) if len(np.unique(y_true)) > 1 else 0.0

    return {
        "threshold": round(float(threshold), 6),
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "pr_auc": round(pr_auc, 6),
        "roc_auc": round(roc_auc, 6),
        "fpr": round(fpr, 6),
        "false_alerts_per_hour": round(float(fp / max(span_hours, 1.0)), 2),
        "missed_attacks": int(fn),
    }


def evaluate_multiclass(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    label_names: dict[int, str],
) -> dict[str, Any]:
    labels = sorted(set(np.unique(y_true).tolist()) | set(np.unique(y_pred).tolist()))
    cm = confusion_matrix(y_true, y_pred, labels=labels).tolist()
    per_class = []
    for label in labels:
        binary_true = (y_true == label).astype(int)
        binary_pred = (y_pred == label).astype(int)
        per_class.append(
            {
                "attack_key": int(label),
                "attack_category": label_names.get(int(label), str(label)),
                "support": int(binary_true.sum()),
                "precision": round(float(precision_score(binary_true, binary_pred, zero_division=0)), 6),
                "recall": round(float(recall_score(binary_true, binary_pred, zero_division=0)), 6),
                "f1": round(float(f1_score(binary_true, binary_pred, zero_division=0)), 6),
            }
        )

    return {
        "macro_f1": round(float(f1_score(y_true, y_pred, average="macro", zero_division=0)), 6),
        "weighted_f1": round(float(f1_score(y_true, y_pred, average="weighted", zero_division=0)), 6),
        "labels": [label_names.get(int(l), str(l)) for l in labels],
        "confusion_matrix": cm,
        "per_class": per_class,
    }


def evaluate_anomaly(
    y_true: np.ndarray,
    anomaly_score: np.ndarray,
    *,
    target_fpr: float = 0.05,
    span_hours: float = 1.0,
) -> dict[str, Any]:
    threshold = select_threshold_for_max_fpr(y_true, anomaly_score, max_fpr=target_fpr)
    result = evaluate_binary(y_true, anomaly_score, threshold=threshold, span_hours=span_hours)
    result["target_fpr"] = target_fpr
    return result


def top_feature_importance(pipeline, top_k: int = 15) -> list[dict[str, Any]]:
    """Return top feature importances from SHAP (if available) or fitted estimator."""
    estimator = pipeline.named_steps.get("model")
    preprocessor = pipeline.named_steps.get("preprocess")
    if estimator is None or preprocessor is None:
        return []
    try:
        feature_names = list(preprocessor.get_feature_names_out())
    except Exception:
        return []

    importances = None
    if hasattr(estimator, "feature_importances_"):
        importances = np.asarray(estimator.feature_importances_, dtype=float)
    elif hasattr(estimator, "coef_"):
        coef = np.asarray(estimator.coef_, dtype=float)
        importances = np.abs(coef).mean(axis=0) if coef.ndim > 1 else np.abs(coef)

    if importances is None or len(importances) != len(feature_names):
        return []

    pairs = sorted(zip(feature_names, importances.tolist()), key=lambda item: item[1], reverse=True)[:top_k]
    return [{"feature": name, "importance": round(val, 6)} for name, val in pairs]
