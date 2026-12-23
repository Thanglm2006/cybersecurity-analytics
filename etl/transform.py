from __future__ import annotations

import hashlib
import ipaddress

import pandas as pd


def parse_port(value: object) -> int:
    try:
        text = str(value).strip()
        if not text or text in {"-", "nan", "None"}:
            return -1
        parsed = int(text, 16) if text.lower().startswith("0x") else int(float(text))
        return parsed if 0 <= parsed <= 65535 else -1
    except (ValueError, TypeError, OverflowError):
        return -1


def _clean_category(value: object, *, default: str = "unknown") -> str:
    text = str(value).strip()
    return default if not text or text in {"-", "nan", "None"} else text


def _attack_name(value: object) -> str:
    text = _clean_category(value, default="Normal").strip()
    if text.lower() in {"normal", "benign"}:
        return "Normal"
    return {"backdoor": "Backdoors", "worms": "Worms"}.get(text.lower(), text)


def transform_frame(frame: pd.DataFrame, seen: set[str] | None = None) -> pd.DataFrame:
    out = frame.copy()
    rename = {"sload": "sload", "dload": "dload", "stime": "stime", "ltime": "ltime"}
    out.rename(columns=rename, inplace=True)
    for col in ("sport", "dsport"):
        if col in out:
            out[col] = out[col].map(parse_port).astype("int32")
    # Keep canonical UNSW names and expose the aliases used by the ML pipeline.
    if "sport" in out:
        out["src_port"] = out["sport"]
    if "dsport" in out:
        out["dst_port"] = out["dsport"]
    for col in out.select_dtypes(include="object").columns:
        out[col] = out[col].astype("string").str.strip()
    if "proto" in out:
        out["proto"] = out["proto"].str.lower()
    if "state" in out:
        out["state"] = out["state"].str.upper()
    if "service" in out:
        out["service"] = out["service"].map(lambda x: _clean_category(x, default="none").lower())
    if "attack_cat" in out:
        out["attack_cat"] = out["attack_cat"].map(_attack_name)
    if "label" in out:
        out["label"] = pd.to_numeric(out["label"], errors="coerce").fillna(0).astype("int8")
    if "stime" in out:
        out["start_ts"] = pd.to_numeric(out["stime"], errors="coerce")
    if "ltime" in out:
        out["end_ts"] = pd.to_numeric(out["ltime"], errors="coerce")
    numeric_cols = (
        "dur", "sbytes", "dbytes", "sttl", "dttl", "sloss", "dloss",
        "sload", "dload", "spkts", "dpkts", "swin", "dwin", "stcpb",
        "dtcpb", "smeansz", "dmeansz", "trans_depth", "res_bdy_len",
        "sjit", "djit", "stime", "ltime", "sintpkt", "dintpkt", "tcprtt",
        "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl",
        "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd", "ct_srv_src",
        "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
        "ct_dst_sport_ltm", "ct_dst_src_ltm",
    )
    for col in numeric_cols:
        if col in out:
            out[col] = pd.to_numeric(out[col], errors="coerce")
    if "dur" in out:
        out["duration_s"] = out["dur"]
    if "srcip" in out and "dstip" in out:
        out["src_host_key"] = out["srcip"].map(lambda x: hashlib.sha256(str(x).encode()).hexdigest()[:16])
        out["dst_host_key"] = out["dstip"].map(lambda x: hashlib.sha256(str(x).encode()).hexdigest()[:16])
    key_cols = [c for c in ("srcip", "sport", "dstip", "dsport", "proto", "stime", "ltime") if c in out]
    keys = out[key_cols].astype("string").fillna("").agg("|".join, axis=1).map(lambda x: hashlib.sha256(x.encode()).hexdigest())
    seen = seen if seen is not None else set()
    duplicate_flags = []
    for key in keys:
        duplicate_flags.append(key in seen)
        seen.add(key)
    out["is_duplicate"] = duplicate_flags
    if "capture_session" not in out:
        out["capture_session"] = 1
    out["flow_id"] = range(1, len(out) + 1)
    return out
