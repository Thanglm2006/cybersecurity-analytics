# Blueprint: Data Warehouse phân tích an ninh mạng (UNSW-NB15)

## 1. Đề tài giải quyết điều gì?

Đây là đề tài **phân tích an ninh mạng**. Lưu lượng mạng chỉ là *bằng chứng đầu vào*. Đầu ra phải giúp người vận hành an ninh (SOC) ra quyết định.

| Câu hỏi an ninh | Phân tích lưu lượng thông thường | Đề tài này |
|---|---|---|
| Có chuyện gì? | Bao nhiêu byte, giao thức nào nhiều | Kết nối nào là **tấn công** |
| Loại gì? | Không trả lời | Thuộc nhóm nào trong 9 nhóm tấn công |
| Ai, nhắm vào đâu? | Top IP theo dung lượng | Nguồn tấn công, máy bị nhắm, dịch vụ bị khai thác |
| Nguy hiểm cỡ nào? | Không trả lời | Mức độ nghiêm trọng, thứ tự ưu tiên xử lý |
| Làm gì tiếp? | Không trả lời | Cảnh báo, điều tra, đề xuất phản ứng |

Chuỗi nghiệp vụ xuyên suốt:

**Thu thập → Phát hiện → Phân loại → Ưu tiên → Điều tra → Phản ứng**

## 2. Kiến trúc tổng thể

```mermaid
flowchart LR
  A["1. Nguồn<br/>4 CSV thô<br/>features + events"] --> B["2. ETL<br/>Python pandas<br/>làm sạch, chuẩn hoá"]
  B --> C[("3. PostgreSQL<br/>stg → dw → mart")]
  C --> D["4a. Dashboard SOC<br/>Superset / Power BI"]
  C --> E["4b. Mô hình ML<br/>scikit-learn, LightGBM"]
  E -->|"cảnh báo, điểm rủi ro"| C
```

Hiểu đơn giản:

| Tầng | Ví như | Việc làm | Công nghệ |
|---|---|---|---|
| Nguồn | Camera ghi hình | Giữ nguyên dữ liệu gốc, không sửa | File CSV |
| ETL | Phòng xử lý | Sửa lỗi, chuẩn hoá, gắn cờ chất lượng | pandas |
| `stg` | Bàn tạm | Chứa dữ liệu sạch trước khi chia bảng | PostgreSQL |
| `dw` | Kho hồ sơ | Dimension và fact (star schema) | PostgreSQL |
| `mart` | Báo cáo tóm tắt | View tổng hợp cho dashboard | PostgreSQL |
| ML | Chuyên viên phân tích | Phát hiện, phân loại, tìm bất thường | scikit-learn, LightGBM |

Vòng phản hồi là điểm quan trọng: kết quả mô hình được ghi **ngược vào kho** (`dw.fact_detection`), nên dashboard hiển thị được cả nhãn thật lẫn cảnh báo của mô hình.

## 3. Phạm vi (giữ cho đề tài vừa sức)

- **Có:** nạp theo lô (batch), star schema, dashboard, 3 lớp mô hình.
- **Chưa cần:** Kafka, Spark, Airflow, deep learning. Với khoảng 2,54 triệu dòng, pandas đọc theo khối và một PostgreSQL là đủ.
- **Hướng mở rộng:** nạp gần thời gian thực, tích hợp SIEM, giám sát trôi dữ liệu.

## 4. Lộ trình đề xuất

| Giai đoạn | Kết quả bàn giao |
|---|---|
| 1. Kho dữ liệu | Schema, ETL, đối soát số dòng |
| 2. Phân tích an ninh | View mart, truy vấn phát hiện theo luật, dashboard |
| 3. Mô hình | Phát hiện nhị phân, phân loại 9 nhóm, phát hiện bất thường |
| 4. Khép vòng | Ghi cảnh báo vào kho, xếp ưu tiên, báo cáo |

## 5. Giới hạn cần nêu trong báo cáo

- Dữ liệu được tạo trong phòng lab bằng IXIA PerfectStorm, không phải mạng doanh nghiệp thật. Tỷ lệ tấn công 12,65% không đại diện cho thực tế.
- Chỉ có hai đợt thu thập (khoảng 30 giờ), không đủ để dự báo xu hướng dài hạn.
- Dữ liệu ở mức luồng (flow), không có nội dung gói tin hay log máy chủ, nên chỉ kết luận được "dấu hiệu tấn công", không khẳng định được máy đã bị xâm nhập.

## Bộ tài liệu

- `02_THIET_KE_SCHEMA.md`: dimension, fact, DDL
- `03_ETL_PANDAS.md`: quy tắc làm sạch và nạp
- `04_PHAN_TICH_AN_NINH.md`: bài toán SOC, truy vấn, dashboard
- `05_MO_HINH_ML.md`: mô hình dự đoán và phân loại
