from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

CATEGORICAL_COLS = ["proto", "service", "state"]

BASE_NUMERIC_COLS = [
    "dst_port",
    "duration_s",
    "sbytes",
    "dbytes",
    "spkts",
    "dpkts",
    "sload",
    "dload",
    "sloss",
    "dloss",
    "smeansz",
    "dmeansz",
    "swin",
    "dwin",
    "tcprtt",
    "synack",
    "ackdat",
    "sjit",
    "djit",
    "sintpkt",
    "dintpkt",
    "trans_depth",
    "res_bdy_len",
    "ct_flw_http_mthd",
    "is_ftp_login",
    "ct_ftp_cmd",
    "is_sm_ips_ports",
    "ct_srv_src",
    "ct_srv_dst",
    "ct_dst_ltm",
    "ct_src_ltm",
    "ct_src_dport_ltm",
    "ct_dst_sport_ltm",
    "ct_dst_src_ltm",
]

TTL_LAB_SENSITIVE_COLS = ["sttl", "dttl", "ct_state_ttl"]

DERIVED_COLS = [
    "total_bytes",
    "total_packets",
    "byte_ratio",
    "pkt_ratio",
    "bytes_per_sec",
    "pkts_per_sec",
]

SKEWED_COLS = [
    "sbytes",
    "dbytes",
    "spkts",
    "dpkts",
    "sload",
    "dload",
    "sloss",
    "dloss",
    "res_bdy_len",
    "total_bytes",
    "total_packets",
    "byte_ratio",
    "pkt_ratio",
    "bytes_per_sec",
    "pkts_per_sec",
    "sjit",
    "djit",
    "sintpkt",
    "dintpkt",
]

# Columns strictly excluded to prevent label leakage or lab memorization.
FORBIDDEN_COLS = {
    "label",
    "attack_key",
    "attack_cat",
    "srcip",
    "dstip",
    "src_host_key",
    "dst_host_key",
    "flow_id",
    "start_ts",
    "stime",
    "ltime",
    "stcpb",
    "dtcpb",
    "is_duplicate",
    "capture_session",
}

FeatureVariant = Literal["full", "no_ttl"]


@dataclass(frozen=True)
class TimeSplit:
    train: pd.DataFrame
    val: pd.DataFrame
    test: pd.DataFrame
    strategy: str


def load_features_from_postgres(dsn: str, limit: int | None = None) -> pd.DataFrame:
    import psycopg

    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            # Avoid exhausting Docker's default 64MB /dev/shm during parallel joins on 2.5M rows.
            cur.execute("SET max_parallel_workers_per_gather = 0")
            if limit is not None:
                cur.execute("SELECT greatest(count(*), 1) FROM dw.fact_connection WHERE is_duplicate = FALSE")
                total_rows = int(cur.fetchone()[0])
                step = max(1, total_rows // int(limit))
                sql = """
                    SELECT f.*
                    FROM mart.v_flow_features f
                    WHERE f.is_duplicate = FALSE
                      AND mod(f.flow_id, %s) = 0
                    ORDER BY f.start_ts, f.flow_id
                    LIMIT %s
                """
                params = (step, int(limit))
            else:
                sql = "SELECT * FROM mart.v_flow_features WHERE is_duplicate = FALSE ORDER BY start_ts, flow_id"
                params = ()
            cur.execute(sql, params)
            columns = [desc.name for desc in cur.description]
            rows = cur.fetchall()
    return pd.DataFrame(rows, columns=columns)


def load_features_from_csv(path: Path) -> pd.DataFrame:
    df = pd.read_csv(path)
    if "is_duplicate" in df.columns:
        df = df[~df["is_duplicate"].astype(bool)].copy()
    return df


def add_derived_features(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    sbytes = pd.to_numeric(out.get("sbytes", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    dbytes = pd.to_numeric(out.get("dbytes", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    spkts = pd.to_numeric(out.get("spkts", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    dpkts = pd.to_numeric(out.get("dpkts", 0), errors="coerce").fillna(0.0).clip(lower=0.0)
    dur = pd.to_numeric(out.get("duration_s", out.get("dur", 0)), errors="coerce").fillna(0.0).clip(lower=0.0)

    out["duration_s"] = dur
    out["total_bytes"] = sbytes + dbytes
    out["total_packets"] = spkts + dpkts
    out["byte_ratio"] = sbytes / (dbytes + 1.0)
    out["pkt_ratio"] = spkts / (dpkts + 1.0)
    out["bytes_per_sec"] = out["total_bytes"] / (dur + 1e-6)
    out["pkts_per_sec"] = out["total_packets"] / (dur + 1e-6)

    if "is_sm_ips_ports" in out.columns:
        out["is_sm_ips_ports"] = pd.to_numeric(out["is_sm_ips_ports"], errors="coerce").fillna(0).astype(int)

    for col in CATEGORICAL_COLS:
        if col in out.columns:
            out[col] = out[col].astype("string").fillna("unknown").str.strip().str.lower()
        else:
            out[col] = "unknown"

    return out


def select_feature_columns(df: pd.DataFrame, variant: FeatureVariant = "full") -> tuple[list[str], list[str]]:
    numeric_candidates = list(BASE_NUMERIC_COLS) + list(DERIVED_COLS)
    if variant == "full":
        numeric_candidates.extend(TTL_LAB_SENSITIVE_COLS)
    numeric = [c for c in numeric_candidates if c in df.columns and c not in FORBIDDEN_COLS]
    categorical = [c for c in CATEGORICAL_COLS if c in df.columns and c not in FORBIDDEN_COLS]
    return numeric, categorical


def _safe_log1p(array: np.ndarray) -> np.ndarray:
    return np.log1p(np.clip(np.asarray(array, dtype=np.float64), a_min=0.0, a_max=None))


def build_preprocessor(
    numeric_cols: list[str],
    categorical_cols: list[str],
    *,
    scale_linear: bool = False,
) -> ColumnTransformer:
    if scale_linear:
        skewed = [c for c in numeric_cols if c in SKEWED_COLS]
        regular = [c for c in numeric_cols if c not in SKEWED_COLS]
        transformers = []
        if skewed:
            transformers.append(
                (
                    "num_skewed",
                    Pipeline(
                        [
                            ("imputer", SimpleImputer(strategy="median")),
                            ("log1p", FunctionTransformer(_safe_log1p, feature_names_out="one-to-one")),
                            ("scaler", StandardScaler()),
                        ]
                    ),
                    skewed,
                )
            )
        if regular:
            transformers.append(
                (
                    "num_regular",
                    Pipeline(
                        [
                            ("imputer", SimpleImputer(strategy="median")),
                            ("scaler", StandardScaler()),
                        ]
                    ),
                    regular,
                )
            )
    else:
        transformers = [
            ("num", Pipeline([("imputer", SimpleImputer(strategy="median"))]), numeric_cols),
        ]

    if categorical_cols:
        transformers.append(
            (
                "cat",
                Pipeline(
                    [
                        ("imputer", SimpleImputer(strategy="most_frequent")),
                        ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
                    ]
                ),
                categorical_cols,
            )
        )

    return ColumnTransformer(transformers=transformers, remainder="drop")


def split_time_based(df: pd.DataFrame, train_frac: float = 0.6, val_frac: float = 0.2) -> TimeSplit:
    if "is_duplicate" in df.columns:
        df = df[~df["is_duplicate"].astype(bool)].copy()
    if "start_ts" in df.columns:
        df = df.sort_values(["start_ts", "flow_id"] if "flow_id" in df.columns else ["start_ts"]).reset_index(drop=True)
    else:
        df = df.reset_index(drop=True)

    n = len(df)
    if n < 10:
        raise ValueError(f"Need at least 10 rows to perform train/val/test split, got {n}")
    train_end = max(1, int(n * train_frac))
    val_end = max(train_end + 1, int(n * (train_frac + val_frac)))
    val_end = min(val_end, n - 1)
    return TimeSplit(
        train=df.iloc[:train_end].reset_index(drop=True),
        val=df.iloc[train_end:val_end].reset_index(drop=True),
        test=df.iloc[val_end:].reset_index(drop=True),
        strategy=f"time_{int(train_frac*100)}_{int(val_frac*100)}_{int((1-train_frac-val_frac)*100)}",
    )


def split_by_capture_session(df: pd.DataFrame) -> TimeSplit | None:
    if "capture_session" not in df.columns:
        return None
    if "is_duplicate" in df.columns:
        df = df[~df["is_duplicate"].astype(bool)].copy()
    s1 = df[df["capture_session"] == 1].sort_values("start_ts" if "start_ts" in df.columns else df.columns[0])
    s2 = df[df["capture_session"] == 2].sort_values("start_ts" if "start_ts" in df.columns else df.columns[0])
    if len(s1) < 10 or len(s2) < 5:
        return None
    val_start = max(1, int(len(s1) * 0.8))
    return TimeSplit(
        train=s1.iloc[:val_start].reset_index(drop=True),
        val=s1.iloc[val_start:].reset_index(drop=True),
        test=s2.reset_index(drop=True),
        strategy="session_1_to_session_2",
    )


def compute_span_hours(df: pd.DataFrame) -> float:
    if "start_ts" not in df.columns or len(df) == 0:
        return 1.0
    ts = pd.to_datetime(df["start_ts"], utc=True, errors="coerce").dropna()
    if len(ts) < 2:
        return 1.0
    hours = (ts.max() - ts.min()).total_seconds() / 3600.0
    return max(hours, 1.0)
