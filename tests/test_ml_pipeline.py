from pathlib import Path

import numpy as np
import pandas as pd
import pytest

sklearn = pytest.importorskip("sklearn")
joblib = pytest.importorskip("joblib")

from ml.config import MLConfig
from ml.features import (
    FORBIDDEN_COLS,
    TTL_LAB_SENSITIVE_COLS,
    add_derived_features,
    select_feature_columns,
    split_by_capture_session,
    split_time_based,
)
from ml.score import score_dataframe
from ml.train_anomaly import train_anomaly_models
from ml.train_binary import train_binary_models
from ml.train_multiclass import train_multiclass_models


def _synthetic_flows(n: int = 120) -> pd.DataFrame:
    rng = np.random.default_rng(42)
    labels = np.array([1 if i % 4 == 0 else 0 for i in range(n)])
    attack_keys = np.where(labels == 1, rng.choice([1, 4, 6], size=n), np.nan)
    sessions = np.where(np.arange(n) < n // 2, 1, 2)
    ts = pd.date_range("2015-01-22", periods=n, freq="min", tz="UTC")
    return pd.DataFrame(
        {
            "flow_id": np.arange(1, n + 1),
            "start_ts": ts,
            "capture_session": sessions,
            "is_duplicate": False,
            "proto": rng.choice(["tcp", "udp"], size=n),
            "service": rng.choice(["http", "dns", "none"], size=n),
            "state": rng.choice(["FIN", "INT", "CON"], size=n),
            "src_host_key": rng.integers(1, 5, size=n),
            "dst_host_key": rng.integers(5, 10, size=n),
            "src_port": rng.integers(1024, 60000, size=n),
            "dst_port": np.where(labels == 1, 80, 53),
            "duration_s": rng.uniform(0.01, 5.0, size=n),
            "sbytes": np.where(labels == 1, rng.integers(5000, 50000, size=n), rng.integers(100, 1200, size=n)),
            "dbytes": rng.integers(50, 4000, size=n),
            "spkts": rng.integers(1, 40, size=n),
            "dpkts": rng.integers(1, 40, size=n),
            "sload": rng.uniform(100, 10000, size=n),
            "dload": rng.uniform(100, 10000, size=n),
            "sloss": rng.integers(0, 5, size=n),
            "dloss": rng.integers(0, 5, size=n),
            "smeansz": rng.integers(40, 1500, size=n),
            "dmeansz": rng.integers(40, 1500, size=n),
            "sttl": np.where(labels == 1, 254, 31),
            "dttl": np.where(labels == 1, 252, 29),
            "swin": rng.integers(0, 255, size=n),
            "dwin": rng.integers(0, 255, size=n),
            "tcprtt": rng.uniform(0, 0.2, size=n),
            "synack": rng.uniform(0, 0.1, size=n),
            "ackdat": rng.uniform(0, 0.1, size=n),
            "sjit": rng.uniform(0, 50, size=n),
            "djit": rng.uniform(0, 50, size=n),
            "sintpkt": rng.uniform(0, 20, size=n),
            "dintpkt": rng.uniform(0, 20, size=n),
            "trans_depth": rng.integers(0, 2, size=n),
            "res_bdy_len": rng.integers(0, 5000, size=n),
            "ct_flw_http_mthd": rng.integers(0, 2, size=n),
            "is_ftp_login": rng.integers(0, 2, size=n),
            "ct_ftp_cmd": rng.integers(0, 2, size=n),
            "is_sm_ips_ports": 0,
            "ct_state_ttl": np.where(labels == 1, 2, 0),
            "ct_srv_src": rng.integers(1, 20, size=n),
            "ct_srv_dst": rng.integers(1, 20, size=n),
            "ct_dst_ltm": rng.integers(1, 20, size=n),
            "ct_src_ltm": rng.integers(1, 20, size=n),
            "ct_src_dport_ltm": rng.integers(1, 20, size=n),
            "ct_dst_sport_ltm": rng.integers(1, 20, size=n),
            "ct_dst_src_ltm": rng.integers(1, 20, size=n),
            "label": labels,
            "attack_key": attack_keys,
        }
    )


def test_feature_selection_excludes_leakage_and_ttl_variant():
    df = add_derived_features(_synthetic_flows(20))
    num_full, cat_full = select_feature_columns(df, variant="full")
    num_no_ttl, _ = select_feature_columns(df, variant="no_ttl")

    assert not (set(num_full + cat_full) & FORBIDDEN_COLS)
    assert all(col in num_full for col in TTL_LAB_SENSITIVE_COLS)
    assert all(col not in num_no_ttl for col in TTL_LAB_SENSITIVE_COLS)


def test_three_layer_training_and_scoring_cascade(tmp_path: Path):
    df = _synthetic_flows(120)
    split = split_time_based(df)
    assert split_by_capture_session(df) is not None

    config = MLConfig(models_dir=tmp_path / "models", reports_dir=tmp_path / "reports", random_state=42)
    b_res = train_binary_models(split, config, variant="no_ttl", save_artifact=True)
    m_res = train_multiclass_models(split, config, variant="no_ttl", save_artifact=True)
    a_res = train_anomaly_models(split, config, variant="no_ttl", save_artifact=True)

    assert b_res["best_model"] in {"logistic_regression", "random_forest", "lightgbm"}
    assert "macro_f1" in m_res["models"][m_res["best_model"]]
    assert "isolation_forest" in a_res["models"]

    scored = score_dataframe(
        split.test,
        binary_bundle=joblib.load(config.models_dir / "binary_no_ttl.joblib"),
        multiclass_bundle=joblib.load(config.models_dir / "multiclass_no_ttl.joblib"),
        anomaly_bundle=joblib.load(config.models_dir / "anomaly_no_ttl.joblib"),
    )
    assert len(scored) == len(split.test)
    assert set(["flow_id", "attack_score", "anomaly_score", "is_alert", "priority"]).issubset(scored.columns)
