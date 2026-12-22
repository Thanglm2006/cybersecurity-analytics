from __future__ import annotations

from collections.abc import MutableSet
from typing import Any

import pandas as pd

ZERO_FILL = ("ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd")
TEXT_COLUMNS = ("srcip", "dstip", "proto", "state", "service", "attack_cat")
FLOAT_COLUMNS = {
    "dur", "sload", "dload", "sjit", "djit", "sintpkt", "dintpkt",
    "tcprtt", "synack", "ackdat",
}


def parse_port(value: Any) -> int:
    text = "" if value is None else str(value).strip()
    if not text or text == "-":
        return -1
    try:
        number = int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return -1
    return number if 0 <= number <= 65535 else -1


def capture_session(timestamp: pd.Timestamp) -> int:
    if timestamp.month == 1:
        return 1
    if timestamp.month == 2:
        return 2
    return 0


def transform_frame(
    frame: pd.DataFrame,
    seen: MutableSet[int] | None = None,
    offset: int = 0,
) -> pd.DataFrame:
    expected = set(TEXT_COLUMNS) | {"sport", "dsport", "stime", "ltime", "label"}
    missing_columns = expected - set(frame.columns)
    if missing_columns:
        raise ValueError(f"Missing columns: {sorted(missing_columns)}")

    df = frame.copy()
    for column in df.columns:
        df[column] = df[column].astype("string").str.strip()

    duplicate_hash = pd.util.hash_pandas_object(df, index=False)
    duplicate = duplicate_hash.duplicated()
    if seen is not None:
        duplicate = duplicate | duplicate_hash.isin(seen)
        seen.update(int(value) for value in duplicate_hash.tolist())

    flags = pd.Series(0, index=df.index, dtype="int64")
    for column in ("sport", "dsport"):
        df[column] = df[column].map(parse_port).astype("int64")
        flags = flags + (df[column].eq(-1).astype("int64") * 1)

    blank_zero = df[list(ZERO_FILL)].eq("").any(axis=1)
    flags = flags + blank_zero.astype("int64") * 2

    for column in df.columns:
        if column in TEXT_COLUMNS or column in {"sport", "dsport", "stime", "ltime"}:
            continue
        df[column] = pd.to_numeric(df[column], errors="coerce")
        if column not in FLOAT_COLUMNS:
            df[column] = df[column].astype("Int64")

    for column in ZERO_FILL:
        df[column] = df[column].fillna(0)
    flags = flags + (~df["is_ftp_login"].isin([0, 1])).astype("int64") * 4

    df["proto"] = df["proto"].str.lower()
    df["state"] = df["state"].str.upper()
    df["service"] = df["service"].str.lower().replace({"-": "none", "": "none"})
    df["attack_cat"] = df["attack_cat"].str.strip().replace({"Backdoor": "Backdoors"})
    missing_attack = df["label"].eq(1) & df["attack_cat"].eq("")
    df.loc[missing_attack, "attack_cat"] = "Unknown"
    flags = flags + missing_attack.astype("int64") * 8

    for column in ("stime", "ltime"):
        df[column] = pd.to_datetime(pd.to_numeric(df[column]), unit="s", utc=True)
    df["capture_session"] = df["stime"].map(capture_session).astype("int16")
    df["is_duplicate"] = duplicate.astype(bool)
    df["dq_flags"] = flags
    df.insert(0, "flow_id", range(offset + 1, offset + len(df) + 1))
    return df
