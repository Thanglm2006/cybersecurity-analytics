# Báo cáo Tổng hợp: Analytical Queries & OLAP trên Data Warehouse UNSW-NB15

Tài liệu này tổng hợp đầy đủ các tính năng **Analytical Queries** và **OLAP** (`Roll-up`, `Drill-down`, `Slice`, `Dice`, `CUBE`) đã triển khai trong dự án **Cybersecurity Analytics (UNSW-NB15)**, kèm vị trí mã nguồn, API và trang Dashboard tương ứng để thuận tiện kiểm tra và chấm điểm.

---

## 1. Bảng tổng hợp trạng thái hoàn thiện

| Hạng mục | Yêu cầu | Trạng thái | SQL | API Endpoint | UI Dashboard |
|---|---|---|---|---|---|
| **OLAP Cube** | Khối dữ liệu đa chiều phục vụ phân tích nhanh | Hoàn thành | [09_olap_and_analytics.sql](../sql/09_olap_and_analytics.sql) (`mart.mv_olap_cube`) | Tất cả `/api/v1/olap/*` | `/olap` (**OLAP & SQL**) |
| **Roll-up** | Gộp chi tiết → tổng quát kèm subtotal & grand total | Hoàn thành | `sql/10_analytical_queries.sql` (B1: `ROLLUP` + `GROUPING()`) | `GET /api/v1/olap/rollup` | Tab **Roll-up** |
| **Drill-down** | Khoan sâu đa cấp theo breadcrumb phân cấp | Hoàn thành | `sql/10_analytical_queries.sql` (B2) | `GET /api/v1/olap/drilldown` | Tab **Drill-down** |
| **Slice** | Cắt 1 lát trên 1 chiều cố định | Hoàn thành | `sql/10_analytical_queries.sql` (B3) | `GET /api/v1/olap/slice` | Tab **Slice & Dice** |
| **Dice** | Cắt khối con trên nhiều chiều đồng thời | Hoàn thành | `sql/10_analytical_queries.sql` (B4) | `GET /api/v1/olap/dice` | Tab **Slice & Dice** |
| **CUBE / GROUPING SETS** | Tổng hợp đa chiều mọi tổ hợp | Hoàn thành | `sql/10_analytical_queries.sql` (B5: `CUBE`) | *(chạy trực tiếp bằng SQL)* | — |
| **Analytical Queries** | CTE, Window Functions, Ranking, Moving Avg, Pareto, Inter-arrival | Hoàn thành | `sql/10_analytical_queries.sql` (A1–A6) | `GET /api/v1/olap/analytics` | Tab **Analytical Queries** |

> [!NOTE]
> Ngoài các phép OLAP ở `/olap`, các trang SOC khác (`/overview`, `/attack-insights`, `/threat-hunting`, `/sources-targets`, `/investigation`, `/incident-response`) cũng hỗ trợ Slice/Dice bằng thanh lọc dùng chung (`FilterBar`) và Drill-down thẳng tới từng IP / từng sự cố 5 phút.

---

## 2. Thiết kế khối OLAP (`mart.mv_olap_cube`)

Khối OLAP được materialize trong [sql/09_olap_and_analytics.sql](../sql/09_olap_and_analytics.sql) giúp mọi truy vấn trên **2.540.047 flows** phản hồi dưới ~10ms và tránh tràn bộ nhớ `/dev/shm` của Docker (`SET max_parallel_workers_per_gather = 0`).

- **Chiều (Dimensions):**
  - Thời gian: `capture_session` → `full_date` → `hour_utc` (0..23h UTC)
  - Giao thức & dịch vụ: `proto` → `service`
  - Tấn công: `tactic` (MITRE ATT&CK) → `attack_cat` → `severity` (0..4) → `is_attack` (0/1)
- **Độ đo (Measures):**
  - `flow_count` (tổng số luồng)
  - `attack_flows` (số luồng tấn công)
  - `total_sbytes`, `total_dbytes`, `total_bytes` (dung lượng mạng)
  - `total_packets` (tổng số gói tin)
  - `sum_duration_s` (tổng thời lượng kết nối)
- **Index tối ưu:** `(capture_session, full_date, hour_utc)`, `(proto, service)`, `(is_attack, attack_cat, severity)`.

---

## 3. Chi tiết các phép OLAP đã triển khai

### 3.1 Roll-up (Gộp lên)
- **Ý nghĩa:** Tổng hợp dữ liệu từ mức chi tiết (`hour_utc`) → mức ngày (`full_date`) → mức đợt thu thập (`capture_session`) → `GRAND_TOTAL`.
- **Kỹ thuật SQL:** `GROUP BY ROLLUP (capture_session, full_date, hour_utc)` kết hợp `GROUPING()` để phân biệt chính xác dòng `HOUR_DETAIL`, `DATE_SUBTOTAL`, `SESSION_SUBTOTAL`, `GRAND_TOTAL`.
- **API:** `GET /api/v1/olap/rollup`
- **UI:** Tab **Roll-up** trên `/olap`, tự tô nổi các dòng subtotal và grand total.

### 3.2 Drill-down (Khoan sâu)
- **Ý nghĩa:** Đi ngược từ tổng quan xuống từng tầng chi tiết hơn.
- **Hệ phân cấp 5 tầng tương tác:**
  `capture_session` → `full_date` → `hour_utc` → `attack_cat` → `service`
- **Tính năng:** Bấm vào bất kỳ dòng nào để khoan xuống tầng kế tiếp; bấm breadcrumb phía trên để quay ngược lên (roll back up); mỗi dòng kèm tỷ trọng `share_pct` trong cấp hiện tại.
- **API:** `GET /api/v1/olap/drilldown?level=...&capture_session=...&full_date=...&hour_utc=...&attack_cat=...`
- **UI:** Tab **Drill-down** trên `/olap`.

### 3.3 Slice (Cắt lát)
- **Ý nghĩa:** Cố định **1 giá trị trên 1 chiều duy nhất** để xem phân bố theo chiều khác (ví dụ: cố định `severity = 4`, hoặc `capture_session = 2`).
- **API:** `GET /api/v1/olap/slice?dimension=severity&value=4&breakdown_by=attack_cat`
- **UI:** Khối **SLICE** trong tab **Slice & Dice** (có biểu đồ cột ECharts + bảng số liệu).

### 3.4 Dice (Cắt khối con)
- **Ý nghĩa:** Lọc **nhiều chiều cùng lúc** bằng nhiều giá trị (`ANY(...)`, `BETWEEN`) để tạo khối con (ví dụ: `Session IN (1, 2)` AND `proto IN ('tcp', 'udp')` AND `severity IN (3, 4)` AND `hour_utc BETWEEN 0 AND 12`).
- **API:** `GET /api/v1/olap/dice?sessions=1,2&protos=tcp,udp&severities=3,4&hour_min=0&hour_max=12`
- **UI:** Khối **DICE** trong tab **Slice & Dice** với chip chọn nhiều cho Session, Severity, Protocol, Attack Category và khoảng giờ UTC.

### 3.5 CUBE / GROUPING SETS
- **Ý nghĩa:** Sinh tổng hợp cho mọi tổ hợp của `(capture_session, proto, severity)` trong một truy vấn duy nhất.
- **Vị trí:** Truy vấn **B5** trong [sql/10_analytical_queries.sql](../sql/10_analytical_queries.sql).

---

## 4. Chi tiết các Analytical Queries đã triển khai

Tất cả câu SQL đầy đủ nằm trong [sql/10_analytical_queries.sql](../sql/10_analytical_queries.sql):

| Mã | Tên phân tích | Kỹ thuật SQL | Câu hỏi nghiệp vụ |
|---|---|---|---|
| **A1** | Top 3 nhóm tấn công mỗi đợt | `WITH`, `ROW_NUMBER()`, `DENSE_RANK()`, `SUM() OVER (PARTITION BY ...)` | Trong từng `capture_session`, 3 loại tấn công nào chiếm tỷ trọng cao nhất? |
| **A2** | Tăng trưởng theo giờ, tích luỹ & trung bình trượt | `LAG()`, `SUM() OVER (... UNBOUNDED PRECEDING)`, `AVG() OVER (... 2 PRECEDING)` | Tấn công tăng/giảm bao nhiêu % so với giờ trước? Xu hướng 3 giờ gần nhất ra sao? |
| **A3** | Phân tích Pareto 80/20 kẻ tấn công | `SUM() OVER (ORDER BY ...)`, `CASE` | Nhóm ít IP nguồn nào gây ra ~80% tổng số lưu lượng tấn công? |
| **A4** | Phân vị rủi ro hệ thống đích | `NTILE(4)`, `PERCENT_RANK()` | Host đích nào nằm ở nhóm rủi ro cao nhất (Q1 / top percentile)? |
| **A5** | Tỷ lệ tấn công dịch vụ vs TB toàn cục | `AVG() OVER ()` | Dịch vụ nào (`http`, `dns`, `smtp`, `ssh`...) có tỷ lệ tấn công cao hơn mức trung bình toàn mạng? |
| **A6** | Khoảng cách giữa các đợt tấn công (Burst Gap) | `LAG(start_ts)`, `extract(epoch FROM ...)` | Các IP nguồn tấn công dồn dập nhất có khoảng cách trung bình bao nhiêu giây giữa 2 attack flow? *(chạy trong `10_analytical_queries.sql`)* |

Ngoài ra, các materialized view phân tích an ninh sâu hiện có cũng sử dụng CTE, `DISTINCT ON`, `FILTER (WHERE ...)`, `stddev_pop`, `ln()`, `array_agg` trong [sql/04_mart.sql](../sql/04_mart.sql) và [sql/07_deep_security_mart.sql](../sql/07_deep_security_mart.sql).

---

## 5. Cách chạy & kiểm chứng trên server

1. Cập nhật code và xây lại `mart.mv_olap_cube` (tự cấp quyền `SELECT` cho `soc_api_ro` và restart backend/frontend):
   ```bash
   bash stop_all.sh && git pull && ./setup_and_run.sh
   ```
2. Mở giao diện OLAP trực tiếp:
   - **https://dw.caelestial.store/olap** (mục **OLAP & SQL** trên sidebar; có nút **Xem SQL mẫu** ngay trên trang).
3. Hoặc chạy trực tiếp toàn bộ bộ truy vấn mẫu bằng `psql` trong Docker:
   ```bash
   docker exec -i unsw-nb15-postgres psql -U dw_user -d unsw_nb15 < sql/10_analytical_queries.sql
   ```
4. Tài liệu API tự động (OpenAPI):
   - **https://dw-api.caelestial.store/docs** (nhóm endpoint `/api/v1/olap/*`).
