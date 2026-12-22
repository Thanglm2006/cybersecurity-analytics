# ETL bằng pandas → PostgreSQL

Thiết kế này dùng pandas, **thay cho** phương án DuckDB (`etl/clean_staging.sql`) ghi trong `RAW_DATA_ANALYSIS.md`. Nên cập nhật ghi chú đó. Mã dưới đây là khung đề xuất, chưa chạy thử.

## 1. Luồng xử lý

```mermaid
flowchart LR
  E["Extract<br/>đọc theo khối 100k"] --> T["Transform<br/>pandas"] --> S[("stg.flow_clean<br/>COPY")] --> L["Load<br/>SQL: dim → fact"] --> Q["Đối soát"]
```

pandas lo làm sạch; việc tra khoá dimension và chia fact dùng SQL vì nhanh và ít lỗi hơn.

## 2. Quy tắc làm sạch

| Vấn đề | Xử lý | Cờ `dq_flags` |
|---|---|---|
| File thô không có header | Lấy tên cột từ `features.csv`, viết thường | |
| `features.csv`, `LIST_EVENTS.csv` không phải UTF-8 | Đọc bằng `encoding='cp1252'` | |
| BOM ở file 1 | `encoding='utf-8-sig'` | |
| `ct_src_ ltm` (trường số 44) | Bỏ khoảng trắng trong tên cột | |
| Cổng dạng hex | Đổi sang thập phân | |
| Cổng `-`, rỗng, ngoài 0–65535 | `-1` | 1 |
| `ct_flw_http_mthd`, `is_ftp_login`, `ct_ftp_cmd` trống | `0` | 2 |
| `is_ftp_login` khác 0/1 | Giữ giá trị, gắn cờ để xem xét | 4 |
| `service = '-'` | `none` | |
| `attack_cat` thừa khoảng trắng, `Backdoor` | strip, gộp thành `Backdoors` | |
| `label = 1` nhưng thiếu `attack_cat` | `Unknown` | 8 |
| Dòng trùng 100% | **Giữ lại**, đánh dấu `is_duplicate` từ bản thứ hai | |
| Phân bố lệch mạnh | Giữ nguyên trong kho; `log1p` ở bước ML | |

Về trùng lặp: thời gian chỉ chính xác tới giây, nên hai luồng giống hệt có thể là hành vi lặp thật (quét, DoS). Xoá trong kho sẽ mất bằng chứng. Khi huấn luyện thì lọc `is_duplicate = false`.

## 3. Cấu trúc mã

```
etl/
  config.py      # đường dẫn, chuỗi kết nối (đọc từ biến môi trường)
  extract.py
  transform.py
  load.py
  run_etl.py
sql/
  01_ddl.sql
  02_load_dw.sql
  03_mart.sql
```

## 4. Khung mã chính

```python
import os
import pandas as pd
import psycopg

feat = pd.read_csv("NUSW-NB15_features.csv", encoding="cp1252")
COLS = [c.replace(" ", "").lower() for c in feat["Name"]]

ZERO_FILL = ["ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd"]
TEXT = ["srcip", "dstip", "proto", "state", "service", "attack_cat"]
FLOAT = ["dur", "sload", "dload", "sjit", "djit", "sintpkt", "dintpkt",
         "tcprtt", "synack", "ackdat"]

def parse_port(v: str) -> int:
    try:
        n = int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError:
        return -1
    return n if 0 <= n <= 65535 else -1

def transform(df, seen, offset):
    df = df.apply(lambda s: s.str.strip())
    # trùng lặp xuyên khối và xuyên file
    h = pd.util.hash_pandas_object(df, index=False)
    dup = h.duplicated() | h.isin(seen)
    seen.update(h.tolist())

    flags = pd.Series(0, index=df.index)
    for c in ("sport", "dsport"):
        df[c] = df[c].map(parse_port)
        flags |= (df[c] == -1).astype(int) * 1
    flags |= (df[ZERO_FILL] == "").any(axis=1).astype(int) * 2
    for c in [c for c in df.columns if c not in TEXT]:
        df[c] = pd.to_numeric(df[c], errors="coerce")
        if c not in FLOAT:
            df[c] = df[c].astype("Int64")   # tránh ghi 1 thành 1.0
    df[ZERO_FILL] = df[ZERO_FILL].fillna(0)
    flags |= (~df["is_ftp_login"].isin([0, 1])).astype(int) * 4

    df["proto"] = df["proto"].str.lower()
    df["state"] = df["state"].str.upper()
    df["service"] = df["service"].str.lower().replace({"-": "none", "": "none"})
    df["attack_cat"] = df["attack_cat"].replace({"Backdoor": "Backdoors"})
    missing = (df["label"] == 1) & (df["attack_cat"] == "")
    df.loc[missing, "attack_cat"] = "Unknown"
    flags |= missing.astype(int) * 8

    for c in ("stime", "ltime"):
        df[c] = pd.to_datetime(df[c], unit="s", utc=True)
    df["is_duplicate"] = dup
    df["dq_flags"] = flags
    df.insert(0, "flow_id", range(offset + 1, offset + len(df) + 1))
    return df

def copy_df(conn, df, table):
    cols = ",".join(df.columns)
    with conn.cursor() as cur, cur.copy(
        f"COPY {table} ({cols}) FROM STDIN WITH (FORMAT csv)"
    ) as cp:
        cp.write(df.to_csv(index=False, header=False))

def run():
    seen, offset = set(), 0
    with psycopg.connect(os.environ["DW_DSN"]) as conn:
        conn.execute("TRUNCATE stg.flow_clean")   # chạy lại không nhân đôi
        for i in range(1, 5):
            for chunk in pd.read_csv(
                f"UNSW-NB15_{i}.csv", header=None, names=COLS, dtype=str,
                keep_default_na=False, encoding="utf-8-sig", chunksize=100_000
            ):
                out = transform(chunk, seen, offset)
                offset += len(out)
                copy_df(conn, out, "stg.flow_clean")
```

`stg.flow_clean` gồm `flow_id`, 49 cột trên (cột đếm dùng kiểu số nguyên), `is_duplicate`, `dq_flags`. Bảng này không có khoá ngoại và được làm rỗng trước mỗi lần nạp.

## 5. Nạp từ staging vào kho

Thứ tự: dimension → `fact_connection` → các fact còn lại. Khi chạy lại, `TRUNCATE` các fact trước. Ví dụ:

```sql
INSERT INTO dw.dim_host (ip, is_private)
SELECT ip::inet,
       ip::inet <<= '10.0.0.0/8' OR ip::inet <<= '172.16.0.0/12'
       OR ip::inet <<= '192.168.0.0/16'
FROM (SELECT srcip AS ip FROM stg.flow_clean
      UNION SELECT dstip FROM stg.flow_clean) x
ON CONFLICT (ip) DO NOTHING;

INSERT INTO dw.fact_security_event
SELECT s.flow_id, c.date_key, c.time_key, c.src_host_key, c.dst_host_key,
       a.attack_key
FROM stg.flow_clean s
JOIN dw.fact_connection c USING (flow_id)
JOIN dw.dim_attack_category a ON a.attack_cat = s.attack_cat
WHERE s.label = 1;
```

`fact_app_activity` chỉ nạp khi `service IN ('http','ftp','ftp-data')` hoặc có ít nhất một chỉ số ứng dụng khác 0.

## 6. Đối soát sau nạp

| Kiểm tra | Kỳ vọng |
|---|---|
| `fact_connection` | 2.540.047 |
| `fact_security_event` | 321.283 |
| Số lượng từng nhóm tấn công | Khớp `ref_attack_event` (cộng theo nhóm đã strip) |
| Luồng bình thường | 2.218.764 |
| Cổng nằm ngoài [-1, 65535] | 0 |

**Chênh lệch đã biết:** `LIST_EVENTS` ghi 2.218.761 luồng bình thường (tổng 2.540.044), ít hơn 3 so với báo cáo phân tích. Tổng 9 nhóm tấn công khớp đúng 321.283. Nên ghi nhận, không tự sửa dữ liệu.

## 7. Điểm cần sửa trong `RAW_DATA_ANALYSIS.md`

- Tên trường lỗi `ct_src_ ltm` là trường **44**, không phải 43 (43 là `ct_dst_ltm`).
- `0x20205321` bằng **538.989.345**, không phải 538.997.537.
- Tên tệp train/test có vẻ bị đảo: tài liệu công bố của bộ dữ liệu nêu tập train 175.341 và tập test 82.332 dòng. Hãy kiểm tra trước khi dùng.
