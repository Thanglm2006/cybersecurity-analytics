# Dashboard chính: Giám sát và phân tích tấn công mạng

Trang được đọc từ trên xuống theo mạch điều tra:

**Quy mô → Loại gì → Khi nào → Qua đâu → Ai tấn công ai → Hành vi ra sao → Đào sâu**

## 1. Bố cục một trang

```
┌──────────────────────────────────────────────────────────────────┐
│ LỌC: Đợt | Ngày | Giờ | Loại tấn công | Protocol | Service | IP  │
├──────────────────────────────────────────────────────────────────┤
│ KPI: Tổng luồng | Luồng tấn công | % tấn công | Nguồn | Đích     │
├───────────────────────────────┬──────────────────────────────────┤
│ A. Normal vs Attack (donut)   │ A. 9 loại tấn công (thanh ngang) │
├───────────────────────────────┴──────────────────────────────────┤
│ B. Xu hướng theo thời gian, đánh dấu đỉnh bất thường (đường)     │
│ B. Heatmap ngày × giờ                  | Giờ cao điểm            │
├───────────────────────────────┬──────────────────────────────────┤
│ C. Protocol (thanh chồng)     │ C. Top Destination Port bị đánh  │
├───────────────────────────────┼──────────────────────────────────┤
│ D. Top Source IP tấn công     │ D. Top Destination IP bị nhắm    │
├───────────────────────────────┴──────────────────────────────────┤
│ E. Hồ sơ lưu lượng theo từng loại tấn công (bảng)                │
│ E. Khoảng thời gian traffic cao bất thường (bảng)                │
└──────────────────────────────────────────────────────────────────┘
   F. OLAP: bấm vào biểu đồ để drill-down, slice, dice
```

## 2. View dùng chung

```sql
CREATE VIEW mart.v_flow AS
SELECT c.flow_id, c.start_ts,
       d.capture_session, d.full_date, t.hour,
       hs.ip AS src_ip, hd.ip AS dst_ip, c.dst_port,
       p.proto, sv.service, c.duration_s,
       v.sbytes, v.dbytes, v.sbytes + v.dbytes AS bytes,
       v.spkts + v.dpkts AS pkts,
       COALESCE(a.attack_cat, 'Normal') AS attack_cat,
       (e.flow_id IS NOT NULL) AS is_attack
FROM dw.fact_connection c
JOIN dw.dim_date d USING (date_key)
JOIN dw.dim_time t USING (time_key)
JOIN dw.dim_host hs ON hs.host_key = c.src_host_key
JOIN dw.dim_host hd ON hd.host_key = c.dst_host_key
JOIN dw.dim_protocol p USING (protocol_key)
JOIN dw.dim_service sv USING (service_key)
JOIN dw.fact_traffic_volume v USING (flow_id)
LEFT JOIN dw.fact_security_event e USING (flow_id)
LEFT JOIN dw.dim_attack_category a USING (attack_key);
```

Với khoảng 2,54 triệu dòng, nên tạo materialized view tổng hợp theo phút, giờ cho các biểu đồ hay dùng.

## 3. A. Attack Analysis

| Chỉ tiêu | Số liệu từ báo cáo phân tích |
|---|---|
| Normal | 2.218.764 (87,35%) |
| Attack | 321.283 (12,65%) |
| Generic | 215.481 (67,07% số tấn công) |
| Exploits | 44.525 (13,86%) |
| Fuzzers | 24.246 (7,55%) |
| DoS | 16.353 (5,09%) |
| Reconnaissance | 13.987 (4,35%) |
| Analysis | 2.677 (0,83%) |
| Backdoors | 2.329 (0,72%) |
| Shellcode | 1.511 (0,47%) |
| Worms | 174 (0,05%) |

```sql
SELECT attack_cat, count(*) AS flows, sum(bytes) AS bytes
FROM mart.v_flow GROUP BY attack_cat ORDER BY flows DESC;
```

Nên cho chuyển giữa **tỷ lệ theo số luồng** và **theo dung lượng**, vì hai tỷ lệ có thể khác nhau nhiều. Biểu đồ loại tấn công dùng thanh ngang để vẫn thấy được Worms.

## 4. B. Temporal Analysis

### Dữ liệu bao phủ bao lâu?

| Đợt | Bắt đầu (UTC) | Kết thúc (UTC) | Thời lượng | Số ngày lịch |
|---|---|---|---|---|
| 1 | 22/01/2015 11:49:37 | 23/01/2015 03:00:00 | 15 giờ 10 phút 23 giây | 2 (22 và 23/01) |
| 2 | 17/02/2015 22:00:00 | 18/02/2015 12:21:09 | 14 giờ 21 phút 09 giây | 2 (17 và 18/02) |
| **Tổng** | | | **29 giờ 31 phút 32 giây** (khoảng 1,23 ngày) | **4 ngày lịch** |

- Các mốc lấy từ `RAW_DATA_ANALYSIS.md`; hãy xác nhận lại bằng truy vấn sau khi nạp. Báo cáo ghi đợt 1 khoảng 16 giờ, nhưng theo chính hai mốc trên chỉ khoảng 15 giờ.
- Theo giờ Việt Nam (UTC+7), đợt 2 nằm trọn trong ngày 18/02 nên tổng còn 3 ngày lịch. Dashboard phải ghi rõ múi giờ (mặc định UTC).

```sql
SELECT capture_session, min(start_ts), max(start_ts),
       max(start_ts) - min(start_ts) AS span,
       count(DISTINCT full_date) AS days
FROM mart.v_flow GROUP BY 1;
```

### Xu hướng và giờ cao điểm

```sql
SELECT capture_session, full_date, hour,
       count(*) AS flows,
       count(*) FILTER (WHERE is_attack) AS attacks,
       round(100.0 * count(*) FILTER (WHERE is_attack) / count(*), 2) AS attack_pct
FROM mart.v_flow
GROUP BY 1,2,3 ORDER BY 1,2,3;
```

"Giờ có nhiều tấn công nhất" hiển thị theo hai cách: **số luồng tấn công** và **tỷ lệ tấn công**. Giờ đầu và cuối mỗi đợt có thể không đủ 60 phút, cần đánh dấu. Hai đợt vẽ tách nhau.

### Có nên phát triển mô hình phát hiện theo chuỗi thời gian?

Biểu đồ xu hướng và giờ cao điểm **chưa đủ để kết luận**. Chúng mô tả tấn công xảy ra khi nào, không cho biết lịch sử truy cập có giúp nhận ra tấn công hay không. Cần bốn bước kiểm tra sau. Bước 1–3 dùng nhãn để khám phá, chỉ nên chạy trên phần dữ liệu train.

**Bước 1. Tấn công có dồn thành đợt không?**

```sql
WITH m AS (
  SELECT capture_session, date_trunc('minute', start_ts) AS minute,
         count(*) FILTER (WHERE is_attack) AS attacks
  FROM mart.v_flow GROUP BY 1,2
)
SELECT capture_session,
       var_samp(attacks) / NULLIF(avg(attacks), 0) AS dispersion
FROM m GROUP BY 1;
```

`dispersion` lớn hơn 1 nhiều lần cho thấy số tấn công biến động mạnh hơn mức ngẫu nhiên đều.

**Bước 2. Phút trước có liên quan đến phút sau không?**

```sql
WITH m AS (
  SELECT capture_session, date_trunc('minute', start_ts) AS minute,
         avg(is_attack::int) AS rate
  FROM mart.v_flow GROUP BY 1,2
), l AS (
  SELECT capture_session, rate,
         lag(rate, 1) OVER w AS lag1, lag(rate, 5) OVER w AS lag5
  FROM m WINDOW w AS (PARTITION BY capture_session ORDER BY minute)
)
SELECT capture_session, corr(rate, lag1) AS r1, corr(rate, lag5) AS r5
FROM l GROUP BY 1;
```

**Bước 3. Trong cùng một cặp nguồn và đích, luồng trước có báo hiệu luồng sau không?**

```sql
WITH f AS (
  SELECT is_attack,
         lag(is_attack) OVER (PARTITION BY capture_session, src_ip, dst_ip
                              ORDER BY start_ts, flow_id) AS prev,
         bool_or(is_attack)     OVER p AS has_attack,
         bool_or(NOT is_attack) OVER p AS has_normal
  FROM mart.v_flow
  WINDOW p AS (PARTITION BY capture_session, src_ip, dst_ip)
)
SELECT prev, count(*) AS flows, avg(is_attack::int) AS attack_rate
FROM f
WHERE prev IS NOT NULL AND has_attack AND has_normal
GROUP BY prev;
```

Chỉ xét các cặp có cả hai loại luồng, vì trong lab máy tấn công thường cố định. Nếu không còn cặp nào thỏa điều kiện thì bước này không kết luận được.

**Bước 4. Đặc trưng thời gian có cải thiện mô hình không?** Đây là bước quyết định.

| Phiên bản | Đặc trưng |
|---|---|
| M0 | Từng luồng, không có `ct_*` |
| M1 | M0 + `ct_*` (đã chứa một phần lịch sử: 100 kết nối gần nhất) |
| M2 | M1 + cửa sổ 10 giây, 60 giây, 5 phút |

Cả ba dùng cùng LightGBM và cùng cách chia dữ liệu. Luồng được chấm điểm khi **kết thúc**, và cửa sổ chỉ gồm các luồng đã kết thúc trước đó. Không đưa nhãn của quá khứ vào đặc trưng.

```python
def window(g, w):
    r = g.set_index("ltime")["bytes"].rolling(w, closed="left")
    return pd.DataFrame({f"src_flows_{w}": r.count().to_numpy(),
                         f"src_bytes_{w}": r.sum().to_numpy()}, index=g.index)

# df cần: capture_session, src_ip, ltime (datetime), bytes
df = df.sort_values(["ltime", "flow_id"])
groups = df.groupby(["capture_session", "src_ip"], sort=False)
for w in ["10s", "60s", "300s"]:
    feats = pd.concat([window(g, w) for _, g in groups])
    df = df.join(feats.fillna(0))
```

`mart.v_flow` chưa có `ltime`; lấy thêm từ `dw.fact_connection.end_ts`.

**Tiêu chí quyết định (đề xuất, chốt trước khi chạy):**

| Kết quả | Kết luận |
|---|---|
| M2 tăng recall ít nhất 2 điểm phần trăm so với M1 ở FPR 1%, cả khi chia theo thời gian và khi train đợt 1, test đợt 2 | Nên phát triển mô hình theo thời gian |
| Chỉ tăng khi chia trong cùng đợt | Chưa đủ: có thể mô hình học lịch phát tấn công của lab |
| Không tăng đáng kể | Giữ mô hình theo từng luồng |

Nếu M1 đã đạt recall trên 98% thì mức tăng 2 điểm khó xảy ra; khi đó so sánh số ca bỏ sót và báo nhầm. Chỉ thử LSTM hoặc mô hình chuỗi khi M2 đã chứng minh được lợi ích.

**Trạng thái hiện tại:** chưa chạy các bước trên, nên **chưa kết luận**.

## 5. C. Network Traffic Analysis

```sql
-- Protocol
SELECT proto, count(*) AS flows,
       count(*) FILTER (WHERE is_attack) AS attacks,
       round(100.0 * count(*) FILTER (WHERE is_attack) / count(*), 2) AS attack_pct
FROM mart.v_flow GROUP BY proto ORDER BY attacks DESC LIMIT 10;

-- Destination port bị tấn công
SELECT dst_port, proto, count(*) AS attacks,
       count(DISTINCT attack_cat) AS types
FROM mart.v_flow
WHERE is_attack AND dst_port > 0
GROUP BY 1,2 ORDER BY attacks DESC LIMIT 15;
```

Toàn bộ lưu lượng gồm TCP 58,86% và UDP 38,99%. Cổng `-1` và `0` bị loại khỏi bảng xếp hạng vì không đại diện cho một dịch vụ.

## 6. D. Source & Destination Analysis

```sql
-- Nguồn tấn công
SELECT src_ip, count(*) AS attacks,
       count(DISTINCT dst_ip) AS targets,
       count(DISTINCT attack_cat) AS types
FROM mart.v_flow WHERE is_attack
GROUP BY 1 ORDER BY attacks DESC LIMIT 10;

-- Đích bị nhắm
SELECT dst_ip, count(*) AS attacks, sum(bytes) AS attack_bytes,
       count(DISTINCT src_ip) AS sources
FROM mart.v_flow WHERE is_attack
GROUP BY 1 ORDER BY attacks DESC LIMIT 10;
```

Bấm vào một IP sẽ lọc toàn trang theo IP đó.

## 7. E. Behavior Analysis

### Mỗi loại tấn công có đặc điểm lưu lượng như thế nào?

Dùng **trung vị và p95** thay cho trung bình, vì dữ liệu lệch rất mạnh.

```sql
SELECT attack_cat, count(*) AS flows,
  percentile_cont(0.5)  WITHIN GROUP (ORDER BY duration_s) AS dur_median,
  percentile_cont(0.5)  WITHIN GROUP (ORDER BY bytes) AS bytes_median,
  percentile_cont(0.95) WITHIN GROUP (ORDER BY bytes) AS bytes_p95,
  percentile_cont(0.5)  WITHIN GROUP (ORDER BY pkts)  AS pkts_median,
  sum(sbytes)::numeric / NULLIF(sum(dbytes), 0) AS src_dst_ratio,
  mode() WITHIN GROUP (ORDER BY proto)   AS top_proto,
  mode() WITHIN GROUP (ORDER BY service) AS top_service
FROM mart.v_flow GROUP BY attack_cat;
```

Luôn giữ dòng `Normal` làm mốc so sánh.

### Khoảng thời gian nào có traffic cao bất thường?

Định nghĩa khởi đầu: phút có số luồng hoặc dung lượng **lớn hơn trung bình + 3 độ lệch chuẩn của chính đợt đó**.

```sql
WITH m AS (
  SELECT capture_session, date_trunc('minute', start_ts) AS minute,
         count(*) AS flows, sum(bytes) AS bytes,
         count(*) FILTER (WHERE is_attack) AS attacks
  FROM mart.v_flow GROUP BY 1,2
), s AS (
  SELECT *,
    avg(flows) OVER w AS af, stddev(flows) OVER w AS sf,
    avg(bytes) OVER w AS ab, stddev(bytes) OVER w AS sb
  FROM m WINDOW w AS (PARTITION BY capture_session)
)
SELECT capture_session, minute, flows, bytes, attacks,
       round((flows - af) / NULLIF(sf, 0), 2) AS z_flows,
       round((bytes - ab) / NULLIF(sb, 0), 2) AS z_bytes
FROM s
WHERE flows > af + 3*sf OR bytes > ab + 3*sb
ORDER BY minute;
```

Traffic cao **chưa chắc là tấn công**, nên bảng kết quả hiển thị kèm số luồng tấn công trong phút đó. Dung lượng được tính vào phút luồng bắt đầu.

## 8. F. OLAP

| Thao tác | Trên dashboard | Ví dụ |
|---|---|---|
| Drill-down | Bấm ngày để xem giờ, rồi phút | 18/02 → 05h UTC → từng phút |
| Roll-up | Thao tác ngược lại | Giờ → ngày → đợt |
| Slice | Cố định một chiều | Chỉ xem DoS |
| Dice | Lọc nhiều chiều cùng lúc | Đợt 2 + TCP + Exploits hoặc DoS |
| Pivot | Đổi hàng và cột | Loại tấn công × protocol |
| Drill-through | Từ số tổng xuống từng luồng | Xem các luồng phía sau một đỉnh |

```sql
-- Drill-down / roll-up
SELECT full_date, hour, count(*) AS attacks
FROM mart.v_flow WHERE is_attack
GROUP BY ROLLUP (full_date, hour) ORDER BY 1,2;

-- Slice
SELECT hour, count(*) FROM mart.v_flow
WHERE attack_cat = 'DoS' GROUP BY hour ORDER BY hour;

-- Dice
SELECT dst_ip, dst_port, count(*) FROM mart.v_flow
WHERE capture_session = 2 AND proto = 'tcp'
  AND attack_cat IN ('Exploits','DoS')
GROUP BY 1,2 ORDER BY 3 DESC LIMIT 20;
```

## 9. Chức năng an ninh bổ sung

Các chức năng này đặt ở **trang phụ**, mở từ trang chính, để trang chính không quá tải.

| Ưu tiên | Chức năng | Trả lời câu hỏi |
|---|---|---|
| Nên có | Hàng đợi cảnh báo theo mức nghiêm trọng | Xử lý gì trước? |
| Nên có | Gộp cảnh báo thành sự cố (nguồn, đích, loại, 5 phút) | Đây là một vụ hay hàng nghìn vụ? |
| Nên có | Điều tra một IP theo dòng thời gian | Máy này đã bị làm gì, theo thứ tự nào? |
| Nên có | Phát hiện quét cổng, DoS, dò mật khẩu bằng luật | Có dấu hiệu nào khi chưa có nhãn? |
| Nên có | Hiệu quả mô hình: bỏ sót, báo nhầm | Tin được cảnh báo đến đâu? |
| Mở rộng | Ma trận nguồn × đích | Ai đánh ai, tập trung hay phân tán? |
| Mở rộng | Phân tích trạng thái kết nối (`state`) | Có nhiều kết nối dở dang hay bị từ chối? |
| Mở rộng | Chuỗi giai đoạn tấn công theo cặp IP | Có đi từ thăm dò sang khai thác không? |
| Mở rộng | Nghi vấn rò rỉ dữ liệu, beaconing, lan truyền | Máy nội bộ có hành vi của máy đã bị chiếm? |
| Mở rộng | Chất lượng dữ liệu | Số liệu có đáng tin không? |

Chuỗi giai đoạn chỉ là **tương quan theo thời gian** trên dữ liệu lab, không chứng minh được một chiến dịch tấn công thật.
