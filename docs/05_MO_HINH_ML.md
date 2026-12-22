# Mô hình dự đoán và phân loại

## 1. Kiến trúc phát hiện 3 lớp

```mermaid
flowchart LR
  F[Luồng mạng] --> B{"Lớp 1<br/>Tấn công?"}
  B -->|Có| M["Lớp 2<br/>Thuộc nhóm nào?"] --> P[Xếp ưu tiên, cảnh báo]
  B -->|Không| A{"Lớp 3<br/>Có bất thường?"}
  A -->|Có| R[Đưa vào hàng chờ điều tra]
  A -->|Không| N[Bình thường]
```

Lớp 1 lọc, lớp 2 gọi tên, lớp 3 vớt những gì mô hình có giám sát chưa từng thấy.

## 2. Lựa chọn mô hình

| Bài toán | Baseline | Mô hình chính | Lý do |
|---|---|---|---|
| Phát hiện tấn công (nhị phân) | Logistic Regression | LightGBM (so với Random Forest) | Hợp dữ liệu bảng, nhanh, giải thích được |
| Phân loại 9 nhóm | Decision Tree | LightGBM multiclass, có class weight | Xử lý quan hệ phi tuyến, mất cân bằng |
| Bất thường | Ngưỡng thống kê | Isolation Forest, huấn luyện trên luồng bình thường | Không cần nhãn tấn công |

**Dự đoán xu hướng (tuỳ chọn):** dự đoán số sự cố trên một máy trong 5 phút tiếp theo bằng LightGBM với đặc trưng trễ. Chỉ nên coi là thử nghiệm: dữ liệu khoảng 30 giờ, và kịch bản tấn công do công cụ sinh ra, nên kết quả không suy rộng được.

## 3. Đặc trưng

| Nhóm | Ví dụ | Nguồn |
|---|---|---|
| Kết nối | proto, service, state, duration, cổng đích | `fact_connection` |
| Dung lượng | bytes, packets, load, loss | `fact_traffic_volume` |
| Truyền tải | TTL, TCP window, RTT, jitter | `fact_transport_behavior` |
| Ứng dụng | trans_depth, ct_ftp_cmd | `fact_app_activity` (thiếu thì điền 0) |
| Ngữ cảnh | các `ct_*`, is_sm_ips_ports | `fact_threat_context` |
| Phái sinh | sbytes/(dbytes+1), bytes mỗi giây, spkts/(dpkts+1) | Tính trong pipeline |

**Phải loại để tránh mô hình "học vẹt":**

- `label`, `attack_cat` (là đáp án).
- `srcip`, `dstip`: trong lab, máy tấn công cố định, mô hình chỉ cần nhớ IP.
- `flow_id`, `stime`, `ltime`, `stcpb`, `dtcpb`.
- `sttl`, `dttl`, `ct_state_ttl`: dễ phản ánh cách dựng lab hơn là hành vi tấn công. Huấn luyện hai phiên bản, **có và không có** ba đặc trưng này, rồi so sánh.

Các `ct_*` tính trên 100 kết nối gần nhất; khi triển khai thật phải có bộ tính trạng thái cho chúng.

View đặc trưng (nhãn đi kèm để huấn luyện, phải tách ra trước khi fit):

```sql
CREATE VIEW mart.v_flow_features AS
SELECT c.flow_id, c.start_ts, c.is_duplicate,
       p.proto, sv.service, st.state, c.dst_port, c.duration_s,
       v.sbytes, v.dbytes, v.spkts, v.dpkts, v.sload, v.dload,
       v.sloss, v.dloss, v.smeansz, v.dmeansz,
       t.sttl, t.dttl, t.swin, t.dwin, t.tcprtt, t.synack, t.ackdat,
       t.sjit, t.djit, t.sintpkt, t.dintpkt,
       a.trans_depth, a.res_bdy_len, a.ct_flw_http_mthd,
       a.is_ftp_login, a.ct_ftp_cmd,
       x.is_sm_ips_ports, x.ct_state_ttl, x.ct_srv_src, x.ct_srv_dst,
       x.ct_dst_ltm, x.ct_src_ltm, x.ct_src_dport_ltm,
       x.ct_dst_sport_ltm, x.ct_dst_src_ltm,
       (e.flow_id IS NOT NULL)::int AS label,
       e.attack_key
FROM dw.fact_connection c
JOIN dw.dim_protocol p USING (protocol_key)
JOIN dw.dim_service sv USING (service_key)
JOIN dw.dim_state st USING (state_key)
JOIN dw.fact_traffic_volume v USING (flow_id)
JOIN dw.fact_transport_behavior t USING (flow_id)
JOIN dw.fact_threat_context x USING (flow_id)
LEFT JOIN dw.fact_app_activity a USING (flow_id)
LEFT JOIN dw.fact_security_event e USING (flow_id);
```

## 4. Chuẩn bị và chia dữ liệu

- Lọc `is_duplicate = false`.
- `log1p` cho các biến lệch mạnh (cần cho Logistic Regression, không bắt buộc với cây).
- Mã hoá biến phân loại; mọi phép fit chỉ thực hiện trên tập train.
- Chia theo thời gian: 60% train, 20% validation, 20% test. Kiểm tra mỗi tập có đủ các nhóm, nhất là Worms.
- Kiểm thử thêm: train đợt 1, test đợt 2, để đo khả năng tổng quát hoá.
- Class weight trước; nếu thử SMOTE thì chỉ áp dụng trên train.

## 5. Đánh giá

| Lớp | Chỉ số chính |
|---|---|
| Nhị phân | Recall tấn công, Precision, PR-AUC, tỷ lệ báo động giả (FPR), số cảnh báo giả mỗi giờ |
| Đa lớp | Macro-F1, recall từng nhóm, ma trận nhầm lẫn |
| Bất thường | Recall tại FPR cố định; thử bằng cách giấu một nhóm tấn công khi huấn luyện lớp 1 |

Không dùng accuracy làm chỉ số chính: đoán "bình thường" cho tất cả đã đạt 87,35%. Ngưỡng cảnh báo chọn trên validation theo chi phí: bỏ sót tấn công thường đắt hơn báo nhầm, nhưng quá nhiều báo nhầm làm SOC bỏ qua cảnh báo.

**Kỳ vọng thực tế:** Generic chiếm 67% tấn công; Worms chỉ có 174 luồng (trước khi lọc trùng). Analysis, Backdoors, DoS thường dễ bị nhầm với Exploits. Nếu kết quả quá kém, có thể gộp nhóm hiếm thành `Rare` và nêu rõ trong báo cáo.

## 6. Triển khai và giải thích

1. Đọc đặc trưng từ kho bằng view `mart.v_flow_features`.
2. Chấm điểm theo lô, ghi vào `dw.fact_detection` kèm `model_key`.
3. Dùng SHAP để nêu lý do của từng cảnh báo cho người điều tra.
4. Lưu pipeline bằng `joblib`, ghi phiên bản và ngưỡng vào `dw.dim_model`.

Khi đánh giá, chỉ tính trên các luồng thuộc tập test, không tính trên dữ liệu đã huấn luyện.
