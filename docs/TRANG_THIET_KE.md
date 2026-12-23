# Đặc tả UI: Trang "Thiết kế hệ thống"

## 1. Mục đích

Giúp người xem hiểu trong vài phút: **dữ liệu được tổ chức ra sao, được xử lý thế nào, và trả lời câu hỏi an ninh gì**. Đây là trang giới thiệu, nội dung tĩnh, không truy vấn dữ liệu trực tiếp.

## 2. Bố cục

```
┌──────────────────────────────────────────────────────────────┐
│ Thiết kế hệ thống phân tích an ninh mạng (UNSW-NB15)         │
│ 2,54 triệu luồng | 49 thuộc tính | 9 loại tấn công           │
├──────────────────────────────────────────────────────────────┤
│ [1. Schema]   [2. ETL]   [3. Miền phân tích]    (tab neo)    │
├──────────────────────────────────────────────────────────────┤
│ Nguồn CSV → pandas → PostgreSQL → Phân tích & mô hình        │
├───────────────────────────────────┬──────────────────────────┤
│ 1. Sơ đồ schema (bấm vào bảng)    │ Chi tiết bảng đang chọn  │
├───────────────────────────────────┴──────────────────────────┤
│ 2. ETL: Extract → Transform → Staging → Load → Đối soát      │
├──────────────────────────────────────────────────────────────┤
│ 3. Năm thẻ miền phân tích                                    │
└──────────────────────────────────────────────────────────────┘
```

## 3. Phần Schema

**Tiêu đề:** Một kết nối, nhiều góc nhìn nghiệp vụ

**Lời dẫn:** Mỗi nhóm nghiệp vụ có một bảng fact riêng, nối với nhau bằng `flow_id`.

```mermaid
flowchart TB
  D["Dimension<br/>date, time, host,<br/>protocol, service, state"] --> C[fact_connection]
  C --- V[fact_traffic_volume]
  C --- T[fact_transport_behavior]
  C --- A[fact_app_activity]
  C --- X[fact_threat_context]
  C --- S[fact_security_event]
  C --- P[fact_detection]
  K[dim_attack_category] --> S
  K --> P
  M[dim_model] --> P
```

### Nội dung khung chi tiết

| Bảng | Ý nghĩa | Cột tiêu biểu |
|---|---|---|
| `fact_connection` | Ai kết nối tới ai, khi nào | src/dst host, src/dst port, start_ts, duration_s |
| `fact_traffic_volume` | Truyền bao nhiêu | sbytes, dbytes, spkts, dpkts, sload, dload |
| `fact_transport_behavior` | TCP/IP hành xử thế nào | sttl, dttl, tcprtt, sjit, djit |
| `fact_app_activity` | Hoạt động HTTP/FTP | trans_depth, ct_flw_http_mthd, ct_ftp_cmd |
| `fact_threat_context` | Dấu hiệu lặp lại, quét, dồn dập | ct_srv_src, ct_dst_ltm, ct_src_dport_ltm |
| `fact_security_event` | Luồng tấn công theo nhãn thật | attack_key |
| `fact_detection` | Kết quả của mô hình | attack_score, is_alert, data_split |
| `dim_date`, `dim_time` | Thời gian | full_date, capture_session, hour, minute |
| `dim_host` | Máy | ip, is_private |
| `dim_protocol`, `dim_service`, `dim_state` | Đặc tính kết nối | proto, service, state |
| `dim_attack_category` | Loại tấn công | attack_cat, tactic, severity |
| `dim_model` | Phiên bản mô hình | name, version, task, threshold |

**Ghi chú hiển thị:** Nhãn tấn công tách khỏi dữ liệu quan sát để giảm rò rỉ nhãn khi huấn luyện. `ref_attack_event` là bảng tham chiếu đứng riêng, dùng để đối soát.

## 4. Phần ETL

**Tiêu đề:** Từ CSV thô đến kho dữ liệu

Hiển thị thành 5 bước ngang; bấm vào bước để mở nội dung.

| Bước | Công cụ | Nội dung hiển thị |
|---|---|---|
| 1. Extract | pandas | Đọc 4 file theo khối 100.000 dòng, gán tên cột từ file features |
| 2. Transform | pandas | Chuẩn hoá cổng, chuỗi, giá trị trống; đánh dấu trùng lặp |
| 3. Staging | `COPY` | Nạp dữ liệu sạch vào `stg.flow_clean` |
| 4. Load | SQL | Nạp dimension, sau đó đến các fact |
| 5. Đối soát | SQL | So số dòng và số lượng từng loại tấn công |

### Bảng "Trước và sau làm sạch"

| Dữ liệu thô | Sau xử lý |
|---|---|
| Không có header | Có tên cột chuẩn |
| `0x000b` ở cột cổng | `11` |
| Cổng `-` hoặc ngoài dải | `-1` và gắn cờ |
| `" Fuzzers "` | `Fuzzers` |
| `Backdoor`, `Backdoors` | `Backdoors` |
| Cờ HTTP/FTP trống | `0` và gắn cờ |
| `service = "-"` | `none` |
| Dòng trùng 100% | Giữ lại, `is_duplicate = true` |

**Số đối soát (kỳ vọng):** 2.540.047 luồng, trong đó 321.283 luồng tấn công.

## 5. Phần Miền phân tích

**Tiêu đề:** Hệ thống trả lời những câu hỏi nào?

Mỗi miền là một thẻ gồm tên, câu hỏi, mô tả ngắn, bảng sử dụng và nút "Xem trên dashboard".

| Thẻ | Câu hỏi | Giới thiệu | Bảng chính |
|---|---|---|---|
| **Attack Analysis** | Bị tấn công loại gì, chiếm bao nhiêu? | So sánh lưu lượng bình thường với tấn công, phân bố 9 loại | security_event, attack_category |
| **Temporal Analysis** | Tấn công diễn ra khi nào? | Độ phủ của hai đợt dữ liệu, xu hướng theo giờ, giờ cao điểm | connection, date, time |
| **Network Traffic Analysis** | Tấn công đi qua đâu? | Protocol và destination port thường bị tấn công | connection, protocol |
| **Source & Destination Analysis** | Ai tấn công, máy nào bị nhắm? | Xếp hạng source IP và destination IP | security_event, host |
| **Behavior Analysis** | Mỗi loại tấn công trông ra sao? | Đặc điểm lưu lượng từng loại, khoảng thời gian traffic cao bất thường | traffic_volume, security_event |

Nút "Xem trên dashboard" mở đúng mục tương ứng: A (Attack), B (Temporal), C (Network), D (Source & Destination), E (Behavior).

## 6. Tương tác và trình bày

- Tab neo cuộn đến từng phần và đứng yên ở đầu trang khi cuộn.
- Bấm vào bảng trong sơ đồ: tô sáng các liên kết và hiện khung chi tiết. Mặc định chọn `fact_connection`.
- Màu: dimension xanh dương, fact dữ liệu quan sát xám, fact an ninh và phát hiện đỏ cam. Luôn kèm chú giải.
- Màn hình hẹp: khung chi tiết xuống dưới sơ đồ, 5 bước ETL và 5 thẻ xếp dọc.
