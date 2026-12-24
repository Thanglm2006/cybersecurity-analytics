from __future__ import annotations

import io
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[3]
MODEL_PATH = Path(
    os.getenv("TEMPORAL_TCN_MODEL_PATH", str(ROOT / "models" / "unsw_nb15_temporal_tcn.pt"))
)
METADATA_PATH = ROOT / "data" / "metadata" / "NUSW-NB15_features.csv"
RAW_DIR = ROOT / "data" / "raw"
SAVED_METRICS_PATH = ROOT / "reports" / "unsw_nb15_raw_predictions.metrics.json"

router = APIRouter(prefix="/api/v1/tcn", tags=["temporal-tcn"])

_MODEL_LOCK = threading.Lock()
_CACHED: dict[str, Any] = {}


class DetectSampleRequest(BaseModel):
    file_index: int = Field(default=1, ge=1, le=4)
    start_row: int = Field(default=0, ge=0)
    n_rows: int = Field(default=2000, ge=50, le=25000)
    batch_size: int = Field(default=256, ge=32, le=1024)


def _get_loaded_bundle() -> dict[str, Any]:
    with _MODEL_LOCK:
        if "model" in _CACHED:
            return _CACHED
        if not MODEL_PATH.is_file():
            raise HTTPException(status_code=503, detail=f"Model not found: {MODEL_PATH}")
        try:
            import torch
            from ml.evaluate_raw_capture import TemporalMultiTaskTCN
        except ImportError as exc:
            raise HTTPException(
                status_code=503,
                detail=f"PyTorch or TCN dependencies missing on server: {exc}",
            ) from exc

        artifact = torch.load(MODEL_PATH, map_location="cpu", weights_only=False)
        state = artifact["state_dict"]
        channels = int(state["blocks.0.conv1.weight"].shape[0])
        classes = list(artifact["label_classes"])
        n_features = int(state["blocks.0.conv1.weight"].shape[1])
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")

        model = TemporalMultiTaskTCN(n_features, len(classes), channels).to(device)
        model.load_state_dict(state)
        model.eval()

        _CACHED.update(
            {
                "artifact": artifact,
                "model": model,
                "device": device,
                "classes": classes,
                "sequence_length": int(artifact["sequence_length"]),
                "threshold_f1": float(artifact["threshold_f1_validation"]),
                "threshold_fpr5": float(artifact["threshold_fpr5_validation"]),
            }
        )
        return _CACHED


def _read_saved_metrics() -> dict[str, Any] | None:
    if not SAVED_METRICS_PATH.is_file():
        return None
    try:
        return json.loads(SAVED_METRICS_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _score_raw_dataframe(raw: pd.DataFrame, *, source_label: str, batch_size: int = 256) -> dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        average_precision_score,
        balanced_accuracy_score,
        classification_report,
        confusion_matrix,
        f1_score,
        matthews_corrcoef,
        precision_score,
        recall_score,
        roc_auc_score,
    )
    from etl.transform import transform_frame
    from ml.evaluate_raw_capture import _predict, _prepare_features

    started = time.perf_counter()
    bundle = _get_loaded_bundle()
    artifact = bundle["artifact"]
    model = bundle["model"]
    device = bundle["device"]
    classes = bundle["classes"]
    sequence_length = bundle["sequence_length"]
    threshold_f1 = bundle["threshold_f1"]
    threshold_fpr5 = bundle["threshold_fpr5"]

    transformed = transform_frame(raw, seen=set())
    # transform_frame converts stime/ltime to UTC timestamps; evaluate_raw_capture sorts by start_ts/stime.
    sort_col = "start_ts" if "start_ts" in transformed.columns else "stime"
    ts_numeric = pd.to_numeric(transformed[sort_col], errors="coerce")
    if ts_numeric.isna().all():
        # Convert datetime series to unix seconds if transform_frame already parsed them.
        ts_dt = pd.to_datetime(transformed[sort_col], utc=True, errors="coerce")
        transformed["_sort_ts"] = (ts_dt.astype("int64") // 10**9).where(ts_dt.notna(), np.nan)
    else:
        transformed["_sort_ts"] = ts_numeric

    invalid_ts = int(transformed["_sort_ts"].isna().sum())
    transformed = transformed.dropna(subset=["_sort_ts"]).copy()
    transformed = transformed.sort_values(["_sort_ts", "flow_id"], kind="stable").reset_index(drop=True)
    if len(transformed) == 0:
        raise HTTPException(status_code=422, detail="No valid timestamped rows found in input CSV")

    x = _prepare_features(transformed, artifact)
    binary_probs, category_probs = _predict(model, x, sequence_length, batch_size, device)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 1)

    binary_pred = (binary_probs >= threshold_f1).astype(np.int8)
    binary_pred_fpr5 = (binary_probs >= threshold_fpr5).astype(np.int8)
    cat_idx = category_probs.argmax(axis=1)
    cat_pred = np.asarray(classes, dtype=object)[cat_idx]

    # Probability histogram (10 bins over [0, 1])
    hist_counts, _ = np.histogram(binary_probs, bins=10, range=(0.0, 1.0))
    prob_histogram = [
        {"bin": f"{i*0.1:.1f}-{(i+1)*0.1:.1f}", "count": int(c)}
        for i, c in enumerate(hist_counts.tolist())
    ]

    # Predicted category counts
    unique_cats, cat_counts = np.unique(cat_pred, return_counts=True)
    predicted_distribution = sorted(
        [{"category": str(c), "count": int(n)} for c, n in zip(unique_cats, cat_counts)],
        key=lambda item: item["count"],
        reverse=True,
    )

    result: dict[str, Any] = {
        "source": source_label,
        "model": "models/unsw_nb15_temporal_tcn.pt",
        "device": str(device),
        "elapsed_ms": elapsed_ms,
        "input_rows": int(len(raw)),
        "invalid_timestamp_rows_dropped": invalid_ts,
        "scored_rows": int(len(transformed)),
        "sequence_length": sequence_length,
        "thresholds": {
            "validation_best_f1": threshold_f1,
            "validation_fpr5": threshold_fpr5,
        },
        "summary": {
            "detected_attacks_f1": int(binary_pred.sum()),
            "detected_attacks_fpr5": int(binary_pred_fpr5.sum()),
            "attack_rate_f1_pct": round(float(binary_pred.mean() * 100), 2),
            "attack_rate_fpr5_pct": round(float(binary_pred_fpr5.mean() * 100), 2),
            "avg_probability": round(float(binary_probs.mean()), 4),
        },
        "predicted_distribution": predicted_distribution,
        "probability_histogram": prob_histogram,
        "binary_metrics": None,
        "category_metrics": None,
    }

    has_label = "label" in transformed.columns and transformed["label"].notna().all()
    y_true = None
    if has_label:
        y_true = pd.to_numeric(transformed["label"]).astype(int).to_numpy()
        unique_y = np.unique(y_true)
        result["binary_metrics"] = {
            "actual_attacks": int(y_true.sum()),
            "actual_normal": int((y_true == 0).sum()),
            "accuracy": round(float(accuracy_score(y_true, binary_pred)), 4),
            "balanced_accuracy": round(float(balanced_accuracy_score(y_true, binary_pred)), 4),
            "precision": round(float(precision_score(y_true, binary_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, binary_pred, zero_division=0)), 4),
            "macro_f1": round(float(f1_score(y_true, binary_pred, average="macro", labels=[0, 1], zero_division=0)), 4),
            "mcc": round(float(matthews_corrcoef(y_true, binary_pred)), 4) if unique_y.size == 2 else 0.0,
            "pr_auc": round(float(average_precision_score(y_true, binary_probs)), 4) if unique_y.size == 2 else None,
            "roc_auc": round(float(roc_auc_score(y_true, binary_probs)), 4) if unique_y.size == 2 else None,
            "confusion_matrix": confusion_matrix(y_true, binary_pred, labels=[0, 1]).tolist(),
            "classification_report": classification_report(
                y_true, binary_pred, labels=[0, 1], target_names=["Normal", "Attack"],
                output_dict=True, zero_division=0,
            ),
        }

    if "attack_cat" in transformed.columns and transformed["attack_cat"].notna().all():
        actual_names = transformed["attack_cat"].replace("", "Normal").astype(str).to_numpy()
        c2i = {name: i for i, name in enumerate(classes)}
        if all(name in c2i for name in actual_names):
            actual_idx = np.asarray([c2i[name] for name in actual_names])
            result["category_metrics"] = {
                "labels": classes,
                "accuracy": round(float(accuracy_score(actual_idx, cat_idx)), 4),
                "macro_f1": round(float(f1_score(actual_idx, cat_idx, average="macro", labels=np.arange(len(classes)), zero_division=0)), 4),
                "weighted_f1": round(float(f1_score(actual_idx, cat_idx, average="weighted", zero_division=0)), 4),
                "confusion_matrix": confusion_matrix(actual_idx, cat_idx, labels=np.arange(len(classes))).tolist(),
                "classification_report": classification_report(
                    actual_idx, cat_idx, labels=np.arange(len(classes)), target_names=classes,
                    output_dict=True, zero_division=0,
                ),
            }

    # Return compact preview rows prioritizing highest attack probabilities & mismatches
    preview_indices = list(range(min(len(transformed), 200)))
    top_risk_indices = np.argsort(-binary_probs)[:120].tolist()
    chosen = list(dict.fromkeys(top_risk_indices + preview_indices))[:200]

    rows: list[dict[str, Any]] = []
    for idx in chosen:
        r = transformed.iloc[idx]
        act_lbl = int(y_true[idx]) if y_true is not None else None
        pred_lbl = int(binary_pred[idx])
        act_cat = str(r.get("attack_cat", "") or ("Normal" if act_lbl == 0 else "Attack")) if has_label else None
        rows.append(
            {
                "flow_id": int(r["flow_id"]),
                "srcip": str(r.get("srcip", "")),
                "dstip": str(r.get("dstip", "")),
                "dsport": int(r.get("dsport", -1)),
                "proto": str(r.get("proto", "")),
                "service": str(r.get("service", "")),
                "attack_probability": round(float(binary_probs[idx]), 4),
                "predicted_label": pred_lbl,
                "predicted_attack_cat": str(cat_pred[idx]),
                "actual_label": act_lbl,
                "actual_attack_cat": act_cat,
                "is_match": (pred_lbl == act_lbl) if act_lbl is not None else None,
            }
        )
    result["predictions"] = rows
    return result


@router.get("/status")
async def tcn_status():
    model_exists = MODEL_PATH.is_file()
    raw_files = sorted(p.name for p in RAW_DIR.glob("UNSW-NB15_[1-4].csv")) if RAW_DIR.exists() else []
    saved = _read_saved_metrics()
    torch_ok = False
    device = "unavailable"
    try:
        import torch

        torch_ok = True
        device = "cuda" if torch.cuda.is_available() else "cpu"
    except ImportError:
        pass

    info: dict[str, Any] = {
        "model_path": "models/unsw_nb15_temporal_tcn.pt",
        "model_exists": model_exists,
        "model_size_bytes": MODEL_PATH.stat().st_size if model_exists else 0,
        "torch_available": torch_ok,
        "device": device,
        "raw_files": raw_files,
        "has_saved_metrics": saved is not None,
        "sequence_length": None,
        "label_classes": [],
        "thresholds": None,
    }
    if model_exists and torch_ok:
        try:
            bundle = _get_loaded_bundle()
            info["sequence_length"] = bundle["sequence_length"]
            info["label_classes"] = bundle["classes"]
            info["thresholds"] = {
                "validation_best_f1": bundle["threshold_f1"],
                "validation_fpr5": bundle["threshold_fpr5"],
            }
        except HTTPException as exc:
            info["load_error"] = exc.detail
    return info


@router.get("/metrics")
async def tcn_saved_metrics():
    return {"metrics": _read_saved_metrics()}


@router.post("/detect-sample")
async def tcn_detect_sample(payload: DetectSampleRequest):
    from etl.extract import canonical_columns

    csv_path = RAW_DIR / f"UNSW-NB15_{payload.file_index}.csv"
    if not csv_path.is_file():
        raise HTTPException(status_code=404, detail=f"Raw capture file not found: {csv_path.name}")
    columns = canonical_columns(METADATA_PATH)
    raw = pd.read_csv(
        csv_path,
        header=None,
        names=columns,
        dtype=str,
        keep_default_na=False,
        encoding="utf-8-sig",
        skiprows=payload.start_row,
        nrows=payload.n_rows,
        low_memory=False,
    )
    if raw.shape[1] != 49:
        raise HTTPException(status_code=422, detail=f"Expected 49 columns, got {raw.shape[1]}")
    raw["capture_session"] = 1 if payload.file_index <= 2 else 2
    return _score_raw_dataframe(
        raw,
        source_label=f"{csv_path.name} (rows {payload.start_row}–{payload.start_row + len(raw)})",
        batch_size=payload.batch_size,
    )


@router.post("/detect-upload")
async def tcn_detect_upload(request: Request):
    from etl.extract import canonical_columns

    body = await request.body()
    if not body:
        raise HTTPException(status_code=422, detail="Empty CSV payload")
    filename = request.headers.get("X-Filename", "uploaded_capture.csv")
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = body.decode("latin-1")

    columns = canonical_columns(METADATA_PATH)
    raw = pd.read_csv(
        io.StringIO(text),
        header=None,
        names=columns,
        dtype=str,
        keep_default_na=False,
        low_memory=False,
        nrows=25000,
    )
    if raw.shape[1] != 49:
        raise HTTPException(status_code=422, detail=f"Expected 49-column headerless UNSW-NB15 CSV, got {raw.shape[1]}")
    raw["capture_session"] = 1
    return _score_raw_dataframe(raw, source_label=f"Upload: {filename} ({len(raw)} rows)")
