from __future__ import annotations

import os
from pathlib import Path

import pandas as pd

from etl.extract import extract_raw_files
from etl.transform import transform_frame


def run(data_dir: Path = Path("data/raw"), output_dir: Path | None = None) -> dict[str, int]:
    output_dir = output_dir or Path("data/processed")
    raw = extract_raw_files(data_dir)
    clean = transform_frame(raw, seen=set())
    # Keep the complete canonical flow table for feature engineering and auditing.
    output_dir.mkdir(parents=True, exist_ok=True)
    features = output_dir / "UNSW_NB15_features.csv"
    clean.to_csv(features, index=False)

    # Chronological holdout: later flows are test data, avoiding random row leakage.
    if "start_ts" in clean:
        ordered = clean.sort_values(["start_ts", "flow_id"], kind="stable", na_position="last")
    else:
        ordered = clean.sort_values("flow_id", kind="stable")
    cut = int(len(ordered) * 0.70)
    train, test = ordered.iloc[:cut], ordered.iloc[cut:]
    # Match the public UNSW train/test schema while preserving labels.
    wanted = ["flow_id", "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes", "rate", "sttl", "dttl", "sload", "dload", "sloss", "dloss", "sintpkt", "dintpkt", "sjit", "djit", "swin", "stcpb", "dtcpb", "dwin", "tcprtt", "synack", "ackdat", "smeansz", "dmeansz", "trans_depth", "res_bdy_len", "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd", "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst", "is_sm_ips_ports", "attack_cat", "label"]
    for col in wanted:
        if col not in clean:
            clean[col] = pd.NA
    ordered = clean.sort_values(["start_ts", "flow_id"], kind="stable", na_position="last") if "start_ts" in clean else clean.sort_values("flow_id", kind="stable")
    train, test = ordered.iloc[:cut], ordered.iloc[cut:]
    train[wanted].to_csv(output_dir / "UNSW_NB15_training-set.csv", index=False)
    test[wanted].to_csv(output_dir / "UNSW_NB15_testing-set.csv", index=False)
    return {"raw_rows": int(len(raw)), "duplicate_rows": int(clean["is_duplicate"].sum()), "feature_rows": int(len(clean)), "training_rows": int(len(train)), "testing_rows": int(len(test))}


def main() -> None:
    data_dir = Path(os.getenv("UNSW_RAW_DIR", "data/raw"))
    output_dir = Path(os.getenv("UNSW_OUTPUT_DIR", "data/processed"))
    result = run(data_dir, output_dir)
    print("ETL complete:", ", ".join(f"{key}={value}" for key, value in result.items()))


if __name__ == "__main__":
    main()
