import pandas as pd

from etl.extract import canonical_columns
from etl.transform import parse_port, transform_frame


def test_parse_port_handles_hex_missing_and_range():
    assert parse_port("0xc0a8") == 49320
    assert parse_port("-") == -1
    assert parse_port("0x20205321") == -1
    assert parse_port("443") == 443


def test_transform_normalizes_raw_sample():
    columns = canonical_columns("data/metadata/NUSW-NB15_features.csv")
    frame = pd.read_csv(
        "data/raw/UNSW-NB15_1.csv",
        header=None,
        names=columns,
        nrows=2,
        dtype=str,
        keep_default_na=False,
        encoding="utf-8-sig",
    )
    frame.loc[0, "sport"] = "0x000b"
    frame.loc[0, "service"] = "-"
    frame.loc[0, "attack_cat"] = " Backdoor "
    frame.loc[0, "label"] = "1"
    output = transform_frame(frame, seen=set())
    assert output.loc[0, "sport"] == 11
    assert output.loc[0, "service"] == "none"
    assert output.loc[0, "attack_cat"] == "Backdoors"
    assert output.loc[0, "capture_session"] == 1
    assert output["flow_id"].tolist() == [1, 2]
