from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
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
from torch.utils.data import DataLoader, Dataset

from etl.extract import canonical_columns
from etl.transform import transform_frame


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MODEL = Path(
    os.getenv("TEMPORAL_TCN_MODEL_PATH", str(ROOT / "models" / "unsw_nb15_temporal_tcn.pt"))
)
DEFAULT_METADATA = ROOT / "data" / "metadata" / "NUSW-NB15_features.csv"


class CausalBlock(nn.Module):
    def __init__(self, cin: int, cout: int, dilation: int, drop: float = 0.15):
        super().__init__()
        self.conv1 = nn.Conv1d(cin, cout, 3, padding=2 * dilation, dilation=dilation)
        self.conv2 = nn.Conv1d(cout, cout, 1)
        self.skip = nn.Conv1d(cin, cout, 1) if cin != cout else nn.Identity()
        self.drop = nn.Dropout(drop)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        z = torch.nn.functional.gelu(self.conv1(x)[..., : x.shape[-1]])
        z = self.drop(torch.nn.functional.gelu(self.conv2(z)))
        return torch.nn.functional.gelu(z + self.skip(x))


class TemporalMultiTaskTCN(nn.Module):
    def __init__(self, n_features: int, n_classes: int, channels: int):
        super().__init__()
        dims = [n_features, channels, channels, channels, channels]
        self.blocks = nn.ModuleList(
            [CausalBlock(dims[i], dims[i + 1], 2**i) for i in range(4)]
        )
        self.attention = nn.Conv1d(channels, 1, 1)
        self.shared = nn.Sequential(
            nn.Linear(channels * 2, 96), nn.GELU(), nn.Dropout(0.20)
        )
        self.binary_head = nn.Linear(96, 1)
        self.category_head = nn.Linear(96, n_classes)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        z = x.transpose(1, 2)
        for block in self.blocks:
            z = block(z)
        weights = torch.softmax(self.attention(z), dim=-1)
        pooled = torch.cat([(z * weights).sum(-1), z[:, :, -1]], dim=1)
        h = self.shared(pooled)
        return self.binary_head(h).squeeze(1), self.category_head(h)


class FlowWindowDataset(Dataset):
    def __init__(self, x: np.ndarray, sequence_length: int):
        self.x = x
        self.sequence_length = sequence_length

    def __len__(self) -> int:
        # Return one prediction per flow. Early windows are left-padded with
        # the first available flow, which also supports short test fixtures.
        return len(self.x)

    def __getitem__(self, index: int) -> torch.Tensor:
        start = index - self.sequence_length + 1
        if start >= 0:
            window = self.x[start : index + 1]
        else:
            prefix = np.repeat(self.x[0:1], -start, axis=0)
            window = np.concatenate([prefix, self.x[: index + 1]], axis=0)
        return torch.from_numpy(window)


def _read_raw_capture(paths: list[Path], metadata_path: Path) -> pd.DataFrame:
    columns = canonical_columns(metadata_path)
    frames: list[pd.DataFrame] = []
    for session, path in enumerate(paths, start=1):
        if not path.is_file():
            raise FileNotFoundError(path)
        frame = pd.read_csv(
            path,
            header=None,
            names=columns,
            dtype=str,
            keep_default_na=False,
            encoding="utf-8-sig",
            low_memory=False,
        )
        if frame.shape[1] != 49:
            raise ValueError(f"{path} has {frame.shape[1]} columns; expected raw 49-column UNSW-NB15 format")
        frame["capture_session"] = session
        frames.append(frame)
    return pd.concat(frames, ignore_index=True)


def _prepare_features(frame: pd.DataFrame, artifact: dict[str, Any]) -> np.ndarray:
    feature_cols = artifact["feature_cols"]
    num_cols = artifact["numeric_cols"]
    cat_cols = artifact["categorical_cols"]
    vocab: dict[str, list[str]] = artifact["category_vocab"]
    x = frame[feature_cols].copy()
    for col in num_cols:
        x[col] = pd.to_numeric(x[col], errors="coerce").replace([np.inf, -np.inf], np.nan)

    medians = pd.Series(artifact["preprocessing_medians"]).reindex(num_cols).fillna(0)
    scaler = artifact["scaler"]
    numeric = scaler.transform(x[num_cols].fillna(medians)).astype(np.float32)
    numeric = np.nan_to_num(numeric, nan=0.0, posinf=100.0, neginf=-100.0)
    numeric = np.clip(numeric, -100.0, 100.0)

    categorical_parts = []
    for col in cat_cols:
        values = x[col].fillna("__missing__").astype(str)
        known = set(vocab[col])
        values = values.where(values.isin(known), "__unknown__")
        categories = vocab[col] + (["__unknown__"] if "__unknown__" not in known else [])
        encoded = pd.get_dummies(
            pd.Categorical(values, categories=categories), dtype=np.float32
        ).to_numpy()
        categorical_parts.append(encoded)
    categorical = (
        np.concatenate(categorical_parts, axis=1).astype(np.float32)
        if categorical_parts
        else np.empty((len(frame), 0), dtype=np.float32)
    )
    output = np.concatenate([numeric, categorical], axis=1).astype(np.float32)
    if not np.isfinite(output).all():
        raise ValueError("Preprocessed model input still contains NaN or infinity")
    return output


def _predict(
    model: nn.Module,
    x: np.ndarray,
    sequence_length: int,
    batch_size: int,
    device: torch.device,
) -> tuple[np.ndarray, np.ndarray]:
    loader = DataLoader(
        FlowWindowDataset(x, sequence_length),
        batch_size=batch_size,
        shuffle=False,
        num_workers=0,
        pin_memory=device.type == "cuda",
    )
    binary_probs: list[np.ndarray] = []
    category_probs: list[np.ndarray] = []
    model.eval()
    with torch.inference_mode():
        for windows in loader:
            windows = windows.to(device, non_blocking=device.type == "cuda")
            binary_logits, category_logits = model(windows)
            if not torch.isfinite(binary_logits).all() or not torch.isfinite(category_logits).all():
                raise FloatingPointError("Model output contains NaN/inf")
            binary_probs.append(torch.sigmoid(binary_logits.float()).cpu().numpy())
            category_probs.append(torch.softmax(category_logits.float(), dim=1).cpu().numpy())
    if not binary_probs:
        raise ValueError(f"Need at least {sequence_length} valid timestamped rows for sequence inference")
    return np.concatenate(binary_probs), np.concatenate(category_probs)


def evaluate_files(
    input_paths: list[Path],
    *,
    model_path: Path = DEFAULT_MODEL,
    metadata_path: Path = DEFAULT_METADATA,
    output_path: Path | None = None,
    batch_size: int = 256,
    warehouse_dsn: str | None = None,
) -> dict[str, Any]:
    if not model_path.is_file():
        raise FileNotFoundError(f"Model artifact not found: {model_path}")
    # The artifact contains a locally generated sklearn scaler; load only trusted model files.
    artifact = torch.load(model_path, map_location="cpu", weights_only=False)
    raw = _read_raw_capture(input_paths, metadata_path)
    transformed = transform_frame(raw, seen=set())
    transformed["start_ts"] = pd.to_numeric(transformed["start_ts"], errors="coerce")
    invalid_timestamp_rows = int(transformed["start_ts"].isna().sum())
    transformed = transformed.dropna(subset=["start_ts"]).copy()
    transformed = transformed.sort_values(["start_ts", "flow_id"], kind="stable").reset_index(drop=True)
    sequence_length = int(artifact["sequence_length"])
    x = _prepare_features(transformed, artifact)

    state = artifact["state_dict"]
    channels = int(state["blocks.0.conv1.weight"].shape[0])
    classes = list(artifact["label_classes"])
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model = TemporalMultiTaskTCN(x.shape[1], len(classes), channels).to(device)
    model.load_state_dict(state)
    binary_probs, category_probs = _predict(model, x, sequence_length, batch_size, device)

    # Dataset emits one prediction per flow; the first windows are left-padded.
    scored = transformed.reset_index(drop=True).copy()
    threshold_f1 = float(artifact["threshold_f1_validation"])
    threshold_fpr5 = float(artifact["threshold_fpr5_validation"])
    binary_pred = (binary_probs >= threshold_f1).astype(np.int8)
    binary_pred_fpr5 = (binary_probs >= threshold_fpr5).astype(np.int8)
    category_pred = category_probs.argmax(axis=1)
    scored["attack_probability"] = binary_probs
    scored["predicted_label"] = binary_pred
    scored["predicted_label_fpr5_threshold"] = binary_pred_fpr5
    scored["predicted_attack_cat"] = np.asarray(classes, dtype=object)[category_pred]
    scored["category_confidence"] = category_probs.max(axis=1)
    model_version = str(artifact.get("model_version") or model_path.stem)

    result: dict[str, Any] = {
        "input_files": [str(path) for path in input_paths],
        "model": str(model_path),
        "device": str(device),
        "input_rows": int(len(raw)),
        "invalid_timestamp_rows_dropped": invalid_timestamp_rows,
        "scored_rows": int(len(scored)),
        "model_version": model_version,
        "sequence_length": sequence_length,
        "thresholds": {"validation_best_f1": threshold_f1, "validation_fpr5": threshold_fpr5},
    }

    if "label" in scored and scored["label"].notna().all():
        y = pd.to_numeric(scored["label"]).astype(int).to_numpy()
        result["binary_metrics_at_validation_f1_threshold"] = {
            "accuracy": float(accuracy_score(y, binary_pred)),
            "balanced_accuracy": float(balanced_accuracy_score(y, binary_pred)),
            "precision": float(precision_score(y, binary_pred, zero_division=0)),
            "recall": float(recall_score(y, binary_pred, zero_division=0)),
            "macro_f1": float(f1_score(y, binary_pred, average="macro", labels=[0, 1], zero_division=0)),
            "mcc": float(matthews_corrcoef(y, binary_pred)),
            "pr_auc": float(average_precision_score(y, binary_probs)),
            "roc_auc": float(roc_auc_score(y, binary_probs)) if np.unique(y).size == 2 else None,
            "confusion_matrix_labels_normal_attack": confusion_matrix(y, binary_pred, labels=[0, 1]).tolist(),
            "classification_report": classification_report(
                y, binary_pred, labels=[0, 1], target_names=["Normal", "Attack"],
                output_dict=True, zero_division=0,
            ),
        }
    if "attack_cat" in scored and scored["attack_cat"].notna().all():
        actual_names = scored["attack_cat"].astype(str).to_numpy()
        class_to_index = {name: i for i, name in enumerate(classes)}
        if all(name in class_to_index for name in actual_names):
            actual_category = np.asarray([class_to_index[name] for name in actual_names])
            result["category_metrics"] = {
                "accuracy": float(accuracy_score(actual_category, category_pred)),
                "balanced_accuracy": float(balanced_accuracy_score(actual_category, category_pred)),
                "macro_f1": float(f1_score(actual_category, category_pred, average="macro", labels=np.arange(len(classes)), zero_division=0)),
                "weighted_f1": float(f1_score(actual_category, category_pred, average="weighted", zero_division=0)),
                "mcc": float(matthews_corrcoef(actual_category, category_pred)),
                "confusion_matrix": confusion_matrix(actual_category, category_pred, labels=np.arange(len(classes))).tolist(),
                "classification_report": classification_report(
                    actual_category, category_pred, labels=np.arange(len(classes)), target_names=classes,
                    output_dict=True, zero_division=0,
                ),
            }

    if warehouse_dsn:
        result["warehouse_rows_written"] = score_to_warehouse(
            warehouse_dsn,
            scored,
            model_version=model_version,
            sequence_length=sequence_length,
            threshold=threshold_f1,
        )

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        scored.to_csv(output_path, index=False)
        metrics_path = output_path.with_suffix(".metrics.json")
        metrics_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        result["predictions_csv"] = str(output_path)
        result["metrics_json"] = str(metrics_path)
    return result


def score_to_warehouse(
    dsn: str,
    scored: pd.DataFrame,
    *,
    model_version: str,
    sequence_length: int,
    threshold: float,
) -> int:
    import psycopg

    with psycopg.connect(dsn) as conn, conn.cursor() as cur:
        cur.execute("SELECT attack_key, attack_cat FROM dw.dim_attack_category")
        category_keys = {name: key for key, name in cur.fetchall()}
        cur.execute(
            "CREATE TEMP TABLE temporal_tcn_score_stage "
            "(LIKE dw.fact_temporal_detection INCLUDING DEFAULTS) ON COMMIT DROP"
        )
        with cur.copy(
            "COPY temporal_tcn_score_stage "
            "(flow_id, model_version, sequence_length, attack_probability, "
            "decision_threshold, predicted_label, predicted_attack_key, category_confidence) "
            "FROM STDIN"
        ) as copy:
            for row in scored.itertuples(index=False):
                predicted_label = bool(row.predicted_label)
                attack_cat = str(row.predicted_attack_cat)
                attack_key = category_keys.get(attack_cat) if predicted_label else None
                copy.write_row(
                    (
                        int(row.flow_id),
                        model_version,
                        sequence_length,
                        float(row.attack_probability),
                        threshold,
                        predicted_label,
                        attack_key,
                        float(row.category_confidence),
                    )
                )
        cur.execute(
            """
            INSERT INTO dw.fact_temporal_detection (
              flow_id, model_version, sequence_length, attack_probability,
              decision_threshold, predicted_label, predicted_attack_key, category_confidence
            )
            SELECT flow_id, model_version, sequence_length, attack_probability,
                   decision_threshold, predicted_label, predicted_attack_key, category_confidence
            FROM temporal_tcn_score_stage
            ON CONFLICT (flow_id, model_version) DO UPDATE SET
              scored_at = now(),
              sequence_length = EXCLUDED.sequence_length,
              attack_probability = EXCLUDED.attack_probability,
              decision_threshold = EXCLUDED.decision_threshold,
              predicted_label = EXCLUDED.predicted_label,
              predicted_attack_key = EXCLUDED.predicted_attack_key,
              category_confidence = EXCLUDED.category_confidence
            """
        )
        return cur.rowcount


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate the saved temporal TCN on raw UNSW-NB15 49-column CSV files."
    )
    parser.add_argument("input_csv", nargs="+", type=Path, help="One or more headerless UNSW-NB15 raw capture files")
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--metadata", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--output", type=Path, default=ROOT / "reports" / "unsw_nb15_raw_predictions.csv")
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--score-to-warehouse", action="store_true")
    parser.add_argument("--dsn", default=None, help="PostgreSQL DSN (defaults to DW_DSN)")
    args = parser.parse_args()
    dsn = args.dsn or os.environ.get("DW_DSN")
    if args.score_to_warehouse and not dsn:
        parser.error("--score-to-warehouse requires --dsn or DW_DSN")
    result = evaluate_files(
        args.input_csv,
        model_path=args.model,
        metadata_path=args.metadata,
        output_path=args.output,
        batch_size=args.batch_size,
        warehouse_dsn=dsn if args.score_to_warehouse else None,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
