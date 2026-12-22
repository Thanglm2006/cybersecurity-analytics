# Plan Build Dự Án UNSW-NB15

## 0. Môi trường thực thi đã chốt

- Python dùng môi trường hệ thống: `python` và `python -m pip`.
- PostgreSQL chạy trong Docker bằng image local hiện có: `postgres:16-alpine`.
- Container mặc định: `unsw-nb15-postgres`, port host `5432`, database `unsw_nb15`.
- Không pull image mới nếu `postgres:16-alpine` đã tồn tại local.
- Mọi lệnh Python, ETL và test trong plan dùng `python`.

Lệnh khởi động PostgreSQL sau khi kiểm tra container hiện có:

```bash
docker run -d --name unsw-nb15-postgres \
  -e POSTGRES_DB=unsw_nb15 \
  -e POSTGRES_USER=dw_user \
  -e POSTGRES_PASSWORD=dw_password \
  -p 5432:5432 \
  postgres:16-alpine
```

Nếu container đã tồn tại thì dùng `docker start unsw-nb15-postgres`, không tạo container thứ hai.

## 1. Hiện trạng và quyết định đầu vào

Repository đã triển khai đầy đủ: Data Warehouse PostgreSQL, ETL pandas (+ nạp `dw.ref_attack_event`), 13 view + 9 materialized view `mart`, bảng trạng thái ứng cứu `soc.incident_response`, FastAPI backend (cổng `8091`), pipeline ML 3 lớp (`ml/`), và React SOC Dashboard 7 trang (cổng `5200`, tunnel `https://dw.caelestial.store`).

- Kiến trúc mục tiêu: `CSV -> pandas ETL -> PostgreSQL -> mart -> API -> React dashboard`; ML cũng đọc từ `mart` và ghi kết quả về `dw`.
- Dữ liệu chính gồm 4 file raw, tổng `2.540.047` dòng và 49 thuộc tính.
- Raw CSV không có header; tên cột lấy từ `NUSW-NB15_features.csv`.
- `UNSW-NB15_LIST_EVENTS.csv` chỉ dùng để đối soát, không nối trực tiếp với từng flow.
- File training có `82.332` records, testing có `175.341` records. Tên file đang đảo so với quy ước thường dùng; giữ nguyên file vật lý nhưng gán lại vai trò logic sau khi kiểm tra.
- Có chênh lệch đã biết: raw có `2.540.047` dòng, trong khi `LIST_EVENTS` ghi tổng `2.540.044`. Không tự sửa, phải ghi nhận trong báo cáo đối soát.

Tiến độ được track trong file này. Phase 0 đến Phase 5 đã chạy đạt; phạm vi hiện tại dừng tại backend FastAPI và test, chưa build React/ML.

Tài liệu nền:

- [Kiến trúc tổng quan](01_TONG_QUAN_KIEN_TRUC.md)
- [Thiết kế schema](02_THIET_KE_SCHEMA.md)
- [ETL pandas](03_ETL_PANDAS.md)
- [Phân tích an ninh](04_PHAN_TICH_AN_NINH.md)
- [Mô hình ML](05_MO_HINH_ML.md)

## 2. Phạm vi build

### Phạm vi thực hiện hiện tại: Phase 0 đến Phase 5

1. Data warehouse PostgreSQL với ba schema:
   - `stg`: dữ liệu sạch trung gian.
   - `dw`: star schema gồm dimensions và facts.
   - `mart`: view phục vụ phân tích và dashboard.
2. ETL batch bằng pandas, đọc theo chunk `100.000` dòng và nạp staging bằng PostgreSQL `COPY`.
3. Phân tích SOC với mart và luật phát hiện, chưa build giao diện.
4. FastAPI backend read-only, OpenAPI và test.

### Tạm hoãn sau Phase 5

- ReactJS dashboard.
- ML ba lớp, SHAP và ghi kết quả model vào `dw.fact_detection`.

### Không nằm trong MVP

- Kafka, Spark, Airflow.
- Deep learning.
- Phân tích packet payload.
- Streaming hoặc near-real-time.
- Tích hợp SIEM thật.
- Dự báo xu hướng dài hạn.

## 3. Các giai đoạn triển khai

### Giai đoạn 0: Chốt data contract và môi trường

**Trạng thái:** Hoàn thành.

**Đầu ra**

- Cấu trúc project.
- Cấu hình đường dẫn và `DW_DSN`.
- Quy ước tên cột canonical.
- Báo cáo inventory dữ liệu.

**Việc cần làm**

- Kiểm tra số dòng, số cột, encoding và BOM của tất cả file.
- Chuẩn hóa `ct_src_ ltm` thành `ct_src_ltm`.
- Kiểm tra header và số dòng của hai file train/test.
- Gán `capture_session` theo hai khoảng thời gian thu thập.
- Ghi nhận sai lệch `2.540.047` và `2.540.044`.
- Chạy Python bằng môi trường hệ thống `python`.
- Chạy PostgreSQL bằng local image `postgres:16-alpine` trong Docker.

### Giai đoạn 1: Xây dựng PostgreSQL warehouse

**Trạng thái:** Hoàn thành; container `unsw-nb15-postgres` healthy, DDL và seed dimensions đã chạy.

**Đầu ra**

```text
sql/
  01_ddl.sql
  02_seed_dimensions.sql
  03_load_dw.sql
  04_mart.sql
```

**Dimensions**

- `dim_date`, `dim_time`, `dim_host`, `dim_protocol`, `dim_service`, `dim_state`.
- `dim_attack_category`, `dim_model`, `ref_attack_event`.

**Facts**

- `fact_connection`.
- `fact_traffic_volume`.
- `fact_transport_behavior`.
- `fact_app_activity`.
- `fact_threat_context`.
- `fact_security_event`.
- `fact_detection`.

**Yêu cầu**

- Primary key, foreign key và unique constraint.
- Index cho timestamp, source host, destination host, attack category và model alert.
- Script có thể chạy lại an toàn.
- Không lưu `label` và `attack_cat` trong các fact quan sát.

### Giai đoạn 2: Xây dựng ETL

**Trạng thái:** Hoàn thành; đã đọc raw theo chunk, COPY vào staging và load toàn bộ facts.

**Đầu ra**

```text
etl/
  config.py
  extract.py
  transform.py
  load.py
  reconcile.py
  run_etl.py
```

**Extract**

- Đọc metadata bằng `cp1252`.
- Đọc raw CSV bằng `utf-8-sig`.
- Không dùng header từ raw file.
- Đọc theo chunk để giới hạn bộ nhớ.

**Transform**

- Parse port decimal/hex; giá trị rỗng, `-` hoặc ngoài `0..65535` thành `-1`.
- Điền `0` cho `ct_flw_http_mthd`, `is_ftp_login`, `ct_ftp_cmd` bị trống.
- Chuẩn hóa `proto` lowercase, `state` uppercase và `service=-` thành `none`.
- Strip `attack_cat`, đổi `Backdoor` thành `Backdoors`.
- Chuyển `stime`, `ltime` sang UTC timestamp.
- Sinh `flow_id` ổn định.
- Gắn `is_duplicate` và `dq_flags`.

**Load**

1. Truncate staging.
2. Load `stg.flow_clean`.
3. Upsert dimensions.
4. Load `fact_connection`.
5. Load các fact hành vi.
6. Load `fact_security_event` cho `label=1`.
7. Commit theo một lần chạy ETL.

### Giai đoạn 3: Đối soát và kiểm soát chất lượng

**Trạng thái:** Hoàn thành; counts, attack groups, FK và port range đã đối soát; report ở `reports/reconciliation.json`.

ETL chỉ được coi là thành công khi đạt các gate sau:

| Kiểm tra | Kỳ vọng |
|---|---:|
| `fact_connection` | `2.540.047` |
| `fact_security_event` | `321.283` |
| Raw mỗi dòng | Đủ 49 cột |
| Port ngoài `[-1, 65535]` | `0` |
| `flow_id` trùng | `0` |
| Fact tham chiếu không tồn tại | `0` |
| Số lượng nhóm attack | Khớp sau khi normalize |
| Dòng duplicate | Giữ lại, có cờ đánh dấu |

Báo cáo phải nêu riêng chênh lệch ba dòng giữa raw dataset và `LIST_EVENTS`.

### Giai đoạn 4: Xây dựng mart và luật SOC

**Trạng thái:** Hoàn thành; `v_port_scan`, `v_target_risk`, `v_flow_features`, `v_alert_queue` đã tạo và kiểm tra trên warehouse.

**Các view chính**

- `mart.v_port_scan`.
- `mart.v_target_risk`.
- `mart.v_alert_queue`.
- `mart.v_flow_timeline`.
- `mart.v_flow_features`.
- View tổng hợp theo giờ và `capture_session`.

**Luật phát hiện ban đầu**

- Một nguồn chạm trên 20 destination port trong một phút.
- Nhiều kết nối dồn vào một đích.
- Nhiều phiên SSH/FTP ngắn từ cùng nguồn.
- Lưu lượng outbound lớn bất thường từ host private.
- Kết nối lặp đều đặn tới cùng destination.
- Một nguồn dùng cùng port để kết nối nhiều host.

Các ngưỡng này là baseline, cần hiệu chỉnh bằng dữ liệu validation.

### Giai đoạn 5: FastAPI backend và kiểm thử

**Trạng thái:** Hoàn thành; FastAPI backend, unit/contract test và PostgreSQL integration smoke test đã đạt.

React frontend không được build trong phase này. Backend chỉ đọc các view `mart`, validate filter và trả response ổn định.

**Stack frontend sau Phase 5 (chưa triển khai)**

- ReactJS + Vite.
- React Router cho bốn route dashboard.
- TanStack Query để gọi API, cache và đồng bộ trạng thái loading/error.
- Axios hoặc `fetch` cho HTTP client; chuẩn hóa response bằng Zod.
- Apache ECharts (`echarts-for-react`) cho line chart, bar chart, heatmap và ma trận source x destination.
- TanStack Table cho bảng alert và kết quả điều tra có phân trang.
- Lucide React cho icon thao tác.
- `date-fns` cho xử lý khoảng thời gian và hiển thị timestamp UTC.

Phần frontend trên chỉ là backlog thiết kế; Phase 5 không tạo thư mục frontend và không chạy build JavaScript.

**Backend API nhỏ bằng FastAPI**

Tạo một service Python riêng bằng FastAPI để React gọi dữ liệu từ các view `mart`. Backend chỉ làm nhiệm vụ đọc dữ liệu, validate filter và định dạng response; không đưa nghiệp vụ ETL hoặc huấn luyện ML vào request handler.

- FastAPI + Uvicorn.
- Pydantic v2 và `pydantic-settings` cho request/response schema và cấu hình môi trường.
- `psycopg` + `psycopg_pool` với async connection pool.
- Role PostgreSQL chỉ có quyền `SELECT` trên các view `mart`.
- `CORSMiddleware` với allowlist origin từ biến môi trường.
- OpenAPI tự sinh tại `/docs` và `/redoc`.

API được version hóa dưới prefix `/api/v1`:

- `GET /healthz`: process còn hoạt động.
- `GET /readyz`: kiểm tra kết nối PostgreSQL.
- `GET /api/v1/overview`
- `GET /api/v1/threats/by-category`
- `GET /api/v1/sources-targets`
- `GET /api/v1/investigations/{ip}`
- `GET /api/v1/alerts`
- `GET /api/v1/model-performance`

Mọi endpoint nhận bộ lọc `capture_session`, khoảng thời gian, source/destination IP, attack category và severity khi phù hợp. Query phải dùng parameterized SQL, có `limit/offset` hoặc cursor pagination, giới hạn `limit` tối đa và không trả dữ liệu thô ngoài phạm vi màn hình.

**Cấu trúc backend**

```text
backend/
  requirements.txt
  .env.example
  app/
    main.py
    core/
      config.py
    db/
      pool.py
    api/
      deps.py
      routes/
        health.py
        overview.py
        threats.py
        investigations.py
        alerts.py
        model_performance.py
    repositories/
      mart_queries.py
    schemas/
      common.py
      overview.py
      threats.py
      investigations.py
      alerts.py
      model_performance.py
  tests/
    test_health.py
    test_api_contract.py
```

**Nguyên tắc quản lý API**

- Khởi tạo và đóng connection pool trong lifecycle của FastAPI.
- Tách route, schema và SQL repository để dễ kiểm thử.
- Dùng một bộ `FilterParams` dùng chung cho các endpoint có cùng bộ lọc.
- Chuẩn hóa lỗi thành response có `code`, `message` và `details`.
- Không cho phép SQL tùy ý từ query string.
- Thiết lập timeout cho truy vấn và log request method, path, status, latency.
- Authentication/authorization có thể bổ sung sau; MVP chỉ chạy trong mạng phát triển với role database read-only.

Chạy local bằng `python -m uvicorn app.main:app --reload --port 8000`.

**Kế hoạch test Phase 5**

- Unit test cho filter, IP/date/session validation, pagination và Pydantic response schema.
- Unit test repository với mock connection để kiểm tra parameterized SQL.
- Integration test với PostgreSQL container sau khi DDL/mart đã chạy.
- Contract test từ OpenAPI cho status code, response fields, lỗi validation `422` và lỗi database.
- Test CORS, query timeout, database unavailable và kết quả rỗng.
- Lệnh chuẩn: `python -m pytest`.

**Kết quả thực thi**

- Môi trường thực tế: Python hệ thống `3.14.5`, dependency được liệt kê trong `requirements.txt`.
- PostgreSQL: Docker image `postgres:16-alpine`, container `unsw-nb15-postgres` healthy.
- Lệnh đã chạy: `DW_API_DW_DSN=... python -m pytest`.
- Kết quả: `10 passed` gồm unit, API contract, transform và PostgreSQL integration smoke test.

**Các route giao diện**

1. `/overview`: tổng số flow, sự cố, nhóm attack, severity và diễn biến theo giờ; tách riêng hai `capture_session`.
2. `/sources-targets`: top source host, destination host, dịch vụ bị nhắm và ma trận source x destination.
3. `/investigation`: chọn IP nguồn hoặc đích để xem timeline, port, protocol, service, bytes và attack category.
4. `/detection-performance`: recall theo nhóm, precision, FPR, PR-AUC, false alerts/hour và flow bị bỏ sót.

**Yêu cầu trải nghiệm**

- Bộ lọc dùng chung giữa các trang và giữ filter trong URL để chia sẻ lại truy vấn.
- Có trạng thái loading, empty, lỗi API và retry.
- Bảng alert hỗ trợ sort, filter, pagination và mở drill-down theo flow/IP.
- Biểu đồ thời gian luôn phân biệt `capture_session`, không nối khoảng trống 26 ngày thành một chuỗi liên tục.
- Layout responsive cho màn hình laptop và tablet.

### Giai đoạn sau Phase 5: Pipeline ML (tạm hoãn)

**Feature engineering**

- Lấy dữ liệu từ `mart.v_flow_features`.
- Loại `label`, `attack_cat`, `srcip`, `dstip`, `flow_id`, timestamp, `stcpb`, `dtcpb`.
- Huấn luyện hai phiên bản có/không có `sttl`, `dttl`, `ct_state_ttl`.
- Dùng `log1p` cho biến lệch mạnh khi cần.
- Encode categorical chỉ fit trên train.
- Lọc `is_duplicate=false`.

**Chia dữ liệu**

- 60% train, 20% validation, 20% test theo thời gian.
- Thử nghiệm bổ sung: train session 1, test session 2.
- Kiểm tra riêng nhóm Worms và các nhóm hiếm.

**Model**

| Bài toán | Baseline | Model chính |
|---|---|---|
| Binary detection | Logistic Regression | LightGBM / Random Forest |
| 9-class classification | Decision Tree | LightGBM multiclass |
| Anomaly detection | Statistical threshold | Isolation Forest |

**Đánh giá**

- Binary: recall attack, precision, PR-AUC, FPR, false alerts/hour.
- Multiclass: Macro-F1, recall từng nhóm, confusion matrix.
- Anomaly: recall tại FPR cố định.
- Không dùng accuracy làm metric chính.

**Triển khai**

- Lưu pipeline bằng `joblib`.
- Ghi metadata model và threshold vào `dw.dim_model`.
- Batch scoring từ `mart.v_flow_features`.
- Ghi kết quả vào `dw.fact_detection`.
- Dùng SHAP cho giải thích cảnh báo.

## 4. Cấu trúc repository sau khi build

```text
DW/
  data/
    metadata/
    raw/
  docs/
  etl/
    config.py
    extract.py
    transform.py
    load.py
    reconcile.py
    run_etl.py
  sql/
    01_ddl.sql
    02_seed_dimensions.sql
    03_load_dw.sql
    04_mart.sql
  infra/
    docker-compose.yml
  ml/
    features.py
    train_binary.py
    train_multiclass.py
    train_anomaly.py
    evaluate.py
    score.py
  models/
  backend/
    requirements.txt
    .env.example
    app/
      main.py
      core/
      db/
      api/
      repositories/
      schemas/
    tests/
  frontend/                 # sau Phase 5
    package.json
    vite.config.js
    src/
      app/
      components/
      pages/
      charts/
      api/
      hooks/
      styles/
  reports/
  requirements.txt
  .env.example
  Makefile
```

## 5. Tiến độ track

| Phase | Nội dung | Trạng thái |
|---|---|---|
| 0 | Data contract và môi trường | Hoàn thành |
| 1 | PostgreSQL warehouse | Hoàn thành; DDL + seed + read-only role (`sql/05_readonly_role.sql`) |
| 2 | ETL pandas | Hoàn thành; staging + facts đã nạp |
| 3 | Đối soát dữ liệu | Hoàn thành; counts/FK/ports + `sql/06_reconcile.sql` |
| 4 | Mart và luật SOC | Hoàn thành; 13 views trong `sql/04_mart.sql` (port scan, DoS, brute force, exfiltration, beaconing, worm, timeline, explorer, model evaluation) |
| 5 | FastAPI backend và test | Hoàn thành; đọc thuần `mart.*`, thêm `/overview/timeline`, `/sources-targets/summary`, `/soc-rules`, logging middleware |
| 6 | Pipeline ML 3 lớp (`ml/`) | Hoàn thành mã nguồn; hỗ trợ `full` & `no_ttl` ablation, time split + session split, batch scoring về `dw.fact_detection` |
| 7 | React SOC Dashboard (`frontend/`) | Hoàn thành mã nguồn & build; 4 route (`/overview`, `/sources-targets`, `/investigation`, `/detection-performance`) với filter đồng bộ URL |

## 6. Thứ tự ưu tiên build đến Phase 5

1. Data audit và chốt contract.
2. PostgreSQL DDL.
3. ETL staging.
4. Load dimensions/facts.
5. Reconciliation.
6. Mart và luật SOC.
7. FastAPI read-only cho các view `mart`, kèm health check, OpenAPI contract và test.

Sau khi Phase 5 đạt test gate mới bắt đầu React dashboard và ML.

## 7. Tiêu chí nghiệm thu đến Phase 5

Phạm vi hiện tại được nghiệm thu khi:

- Toàn bộ raw flow được nạp vào warehouse không mất dòng.
- Các lỗi dữ liệu đã biết được chuẩn hóa và ghi cờ.
- Referential integrity của các fact đạt 100%.
- Các view `mart` trả đúng dữ liệu cho các luật SOC baseline.
- FastAPI có `/healthz`, `/readyz`, OpenAPI schema, validation filter và không cho frontend truy cập PostgreSQL trực tiếp.
- Unit, integration và contract test chạy thành công bằng `python -m pytest`.
- Docker PostgreSQL dùng đúng image `postgres:16-alpine` và container healthy trước khi migration.
- Báo cáo nêu rõ dữ liệu lab, mất cân bằng nhãn, duplicate, hai session và giới hạn khả năng suy rộng.

React dashboard và pipeline ML chưa thuộc tiêu chí nghiệm thu của tiến độ này.
