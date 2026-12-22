# Phân tích an ninh mạng

## 1. Bốn mức phân tích

| Mức | Câu hỏi | Đầu ra |
|---|---|---|
| Mô tả | Đã bị tấn công gì? | Số sự cố theo nhóm, dịch vụ, máy, giờ |
| Chẩn đoán | Diễn ra thế nào? | Dòng thời gian của một nguồn hoặc đích |
| Dự đoán | Luồng mới có phải tấn công? | Xác suất, nhóm tấn công, điểm bất thường |
| Khuyến nghị | Xử lý gì trước? | Hàng đợi cảnh báo và hành động gợi ý |

## 2. Các kịch bản phát hiện

Các luật dưới đây **không dùng nhãn**, nên áp dụng được cho dữ liệu mới. Ngưỡng là giá trị khởi đầu, cần hiệu chỉnh.

| Kịch bản | Dấu hiệu | Fact sử dụng |
|---|---|---|
| Quét cổng | 1 nguồn chạm > 20 cổng đích trong 1 phút | connection |
| DoS | Số kết nối dồn vào 1 đích tăng đột biến | connection, volume |
| Dò mật khẩu | Nhiều phiên ssh/ftp ngắn từ 1 nguồn | connection, app |
| Rò rỉ dữ liệu | `sbytes` từ máy nội bộ ra ngoài cao bất thường | volume, host |
| Backdoor / beaconing | Kết nối lặp đều đặn tới cùng một đích | connection, transport |
| Lan truyền kiểu worm | 1 máy kết nối cùng một cổng tới nhiều máy | connection |

Ví dụ phát hiện quét cổng:

```sql
CREATE VIEW mart.v_port_scan AS
SELECT src_host_key, dst_host_key,
       date_trunc('minute', start_ts) AS minute,
       count(DISTINCT dst_port) AS ports
FROM dw.fact_connection
WHERE dst_port >= 0
GROUP BY 1,2,3
HAVING count(DISTINCT dst_port) > 20;
```

## 3. Máy bị nhắm nhiều nhất

```sql
CREATE VIEW mart.v_target_risk AS
SELECT h.ip,
       count(*)                     AS attack_flows,
       count(DISTINCT e.attack_key) AS attack_types,
       count(DISTINCT e.src_host_key) AS attackers,
       max(a.severity)              AS max_severity
FROM dw.fact_security_event e
JOIN dw.dim_host h ON h.host_key = e.dst_host_key
JOIN dw.dim_attack_category a USING (attack_key)
GROUP BY h.ip;
```

## 4. Xếp ưu tiên cảnh báo

`điểm ưu tiên = xác suất tấn công × severity × trọng số tài sản`

Trọng số tài sản mặc định là 1. Bộ dữ liệu không có thông tin tài sản, nên nếu dùng trọng số khác phải ghi rõ là giả định. Để tránh ngập cảnh báo, gộp các luồng cùng (nguồn, đích, nhóm, cửa sổ 5 phút) thành một sự cố.

| Mức | Nhóm | Hành động gợi ý |
|---|---|---|
| 4 | Worms, Backdoors, Shellcode | Cô lập máy đích, điều tra ngay |
| 3 | Exploits, DoS | Chặn nguồn, kiểm tra bản vá, giới hạn tốc độ |
| 2 | Fuzzers, Generic | Theo dõi, rà soát cấu hình dịch vụ |
| 1 | Reconnaissance, Analysis | Ghi nhận, đưa vào danh sách giám sát |

## 5. Dashboard SOC (4 trang)

1. **Tổng quan mối đe doạ:** số sự cố, tỷ lệ theo nhóm và severity, diễn biến theo giờ.
2. **Nguồn và mục tiêu:** top máy tấn công, top máy và dịch vụ bị nhắm, ma trận nguồn × đích.
3. **Điều tra:** chọn một IP, xem dòng thời gian, cổng, dung lượng, loại tấn công.
4. **Hiệu quả phát hiện:** recall theo nhóm, tỷ lệ báo động giả, số cảnh báo mỗi giờ, các ca bỏ sót.

Hai đợt thu thập cách nhau gần 26 ngày, nên biểu đồ thời gian phải tách theo `capture_session`, không nối liền.
