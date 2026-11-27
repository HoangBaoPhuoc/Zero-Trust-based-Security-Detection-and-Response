# Chốt hướng nghiên cứu: BOLA + đặc trưng User–Object–Permission (UOP)

Ngày chốt: 27/11/2026. Hướng này theo gợi ý của chị (phía GVHD) ngày 20/11.

## 1. Hướng chính

**Câu hỏi nghiên cứu:** ghép log ủy quyền (OPA) và log lưu lượng (Envoy) với danh tính user lấy từ hạ tầng Zero Trust thì có phát hiện được BOLA mà chính sách PDP bỏ sót không, đặc biệt là các kiểu tấn công chậm (slow-drip, interleave)?

- **Đơn vị:** (user, cửa sổ 5 phút) có ít nhất 1 request truy cập object.
- **Feature UOP:**
  - 6 feature chị đề xuất: `unique_object_count`, `resp_bytes_sum` / `resp_bytes_mean`, `new_user_owner_pair_count`, `cross_owner_object_count`, `object_id_sequential_ratio`.
  - Các feature AI gợi ý: `uniq_obj_30m`, `uniq_vs_own_base`, `new_user_object_pair_count`, `max_popularity`, `obj_req_ratio`, `n_kinds`, `pdp_deny_count`, `pdp_foreign_any`.
  - Các feature cần owner thật (`cross_owner_*`, `n_distinct_owners`) chỉ dùng làm **cận trên tham khảo**, vì PDP không có dữ liệu owner của vehicle.
- **So sánh:**
  1. Luật PDP (`verdict == foreign`)
  2. Nhóm A (14 feature HTTP theo đề cương, `ml/features_v2.FEATURES_A`)
  3. A + UOP
  4. Từng feature đứng riêng
- **Thuật toán:** Isolation Forest, LOF, OCSVM (fit trên benign). XGBoost có giám sát dùng để tham khảo, vì đề cương dùng XGBoost.
- **Metric:** ROC, PR-AUC, recall tại 1% FPR, FPR trên benign khó (n1_hard_benign, n3_benign_anomaly), tách riêng theo burst / slow-drip / interleave. Có CI bootstrap.

## 2. Phần phụ (một chương ngắn)

BFLA, step-up và lateral movement (probe) đều bị Zero Trust chặn. Log Zero Trust (BFF audit, OPA deny, SPIFFE) gắn được danh tính cho các lần chặn đó, và một luật đơn giản là bắt hết. Thông điệp: Zero Trust đóng góp ở **chặn và gắn danh tính**, còn học máy dành cho BOLA, loại lọt qua chính sách.

## 3. Không làm tiếp

- Nhóm B thuần (SPIFFE, cross-cloud, B_CORE): ghi lại như một kết quả âm, không có tín hiệu với BOLA.
- Thu thêm benign truy cập nhiều object (mechanic, xe dùng chung): ghi là hạn chế hoặc hướng phát triển, trừ khi chị yêu cầu.

## 4. Dữ liệu

- Campaign: `results/campaign-v8-20261124T1132Z/`.
  - Lịch tấn công: burst đến 27/11 23:42; slow-drip 28/11 02:58 đến 29/11 16:58; interleave 29/11 18:00 đến 30/11 18:57 UTC.
  - Có thể dừng campaign sau khi interleave xong (khoảng 30/11 19:00 UTC). Mốc kết thúc trong plan là 01/12 16:14 UTC.
- **c0001–c0007 là dữ liệu DEV, đã xem trước.** Đánh giá chính thức chỉ chạy **một lần** trên các chunk sau, sau khi đã chốt kế hoạch phân tích.
- Gắn user: token chỉ có ở dòng OPA phía BFF (dòng không mang `object_authz_v6`), nên ghép theo `x-request-id`. BFLA và step-up thì gắn user theo audit log của BFF.

## 5. Kết quả pilot (dev, chỉ có burst) — `results/uop-pilot-20261127/`

| Thí nghiệm | Kết quả chính |
|---|---|
| `uop_pilot.py` | Luật PDP: recall 0.53 (vehicle luôn `unknown`). 6 feature của chị + IForest: ROC 0.82, recall 0, vì các feature đó là hằng số trong benign nên IForest không chia nhánh được. OCSVM: 1.0. Bytes chỉ phản ánh endpoint report hay location. Sequential ratio luôn bằng 0 |
| `a_vs_auop.py` | A một mình đã ROC 0.998–1.0, vì `n_obj` thuộc A. A+UOP chỉ tăng PR-AUC (IForest 0.81 → 0.99), trên 17 cửa sổ tấn công nên chưa kết luận được |
| `a_vs_ab_probes.py` | Luật 4xx hoặc PDP deny đã đạt 1.0 cho BFLA và lateral movement. A+B chỉ hơn A ở PR-AUC (step-up 0.28 → 0.89). Số mẫu 6–12 |

Lý do burst dễ: benign trong lab luôn chỉ truy cập 1 object (xe của chính mình). Vì vậy kết quả là **cận trên**.

## 6. Kết luận dự kiến

> Log Zero Trust đứng riêng không đủ phát hiện BOLA. Khi ghép danh tính Zero Trust với object (UOP), anomaly detection bắt được phần PDP bỏ sót. [Kết quả slow-drip/interleave sẽ quyết định việc kết hợp nhiều feature có hơn từng feature riêng hay không.] Kết quả là cận trên do benign trong lab đồng nhất.

## 7. Còn phải hỏi chị

1. UOP là **nhóm feature mới**, hay là **phần mở rộng của nhóm A**? Đề cương đã xếp `n_obj` và `n_obj_new` vào A.
2. (Tùy chọn) Có cần thu thêm benign truy cập nhiều object để đo báo nhầm thật không?

## 8. Lịch

| Thời gian | Việc |
|---|---|
| 27–30/11 | Campaign chạy tiếp, không đụng vào. Chốt kế hoạch phân tích (file PREREGISTRATION), gửi chị duyệt |
| 01–04/12 | Chạy đánh giá chính thức một lần |
| 05–15/12 | Viết báo cáo (hạn 15/12) |

## 9. ĐÍNH CHÍNH (27/11, sau khi đọc `tests/campaign_adapter_v7.py`)

Mỗi episode BOLA là 4 lần đọc **cùng 1 object** của nạn nhân. Ba kiểu chỉ khác nhịp độ:

| Kiểu | Cách chạy | Tổng thời gian |
|---|---|---|
| burst | cách nhau 2 giây | khoảng 10 giây |
| slow | cách nhau 60 giây | khoảng 3 phút |
| interleave | chờ 20 giây, đọc xe của chính mình, chờ 20 giây, giữa mỗi lần đọc lén | khoảng 2 phút |

Cả 3 kiểu đều gọn trong 1–2 cửa sổ 5 phút. Cửa sổ tấn công luôn có `n_obj = 2` và 1 cặp user–object mới, trong khi benign luôn có `n_obj = 1`.

→ Slow và interleave **gần như chắc chắn cũng tách dễ như burst**. Các mục 1 và 6 ở trên giả định "slow-drip là phép thử của việc kết hợp nhiều feature". **Giả định đó sai.** Với dữ liệu v8, lợi ích của việc kết hợp nhiều feature **không kiểm chứng được**.

Kết luận dự kiến sửa thành:
> Trong lab, cả 3 nhịp tấn công đều tách được dễ dàng, vì attacker đụng object lạ còn user thường thì không. Lợi ích của việc kết hợp nhiều feature cần kịch bản tấn công rải dài hàng giờ hoặc benign truy cập nhiều object; đây là hạn chế và hướng phát triển.

## 10. CHỐT BỘ FEATURE (27/11)

Đơn vị: (user, cửa sổ 5 phút) có ít nhất 1 request truy cập object.

### 10.1 UOP chính: tính từ log Zero Trust + danh tính, không cần dữ liệu owner bên ngoài (9 feature)
| # | Feature | Ý nghĩa | Nguồn | Ghi chú |
|---|---|---|---|---|
| 1 | `unique_object_count` | số object khác nhau trong cửa sổ | Envoy/OPA + user | chị đề xuất; trùng ý với `A_n_obj` |
| 2 | `resp_bytes_sum` | tổng bytes trả về | Envoy + user | chị đề xuất; chú ý: lệch theo endpoint (report > location) |
| 3 | `new_user_object_pair_count` | số cặp user–object lần đầu xuất hiện | OPA + user | trùng ý với `A_n_obj_new` |
| 4 | `uniq_obj_30m` | số object khác nhau trong 30 phút gần nhất | OPA + user | nhìn xa |
| 5 | `uniq_vs_own_base` | số object hiện tại / trung vị của chính user trước đó | OPA + user | so với baseline cá nhân |
| 6 | `max_popularity` | số user khác đã từng đụng object này | OPA + user | object "của ai đó" |
| 7 | `obj_req_ratio` | số object / số request truy cập object | OPA + user | dò nhiều hay đọc lặp |
| 8 | `pdp_foreign_any` | PDP có trả verdict `foreign` không | OPA (object_authz_v6) | tín hiệu thuần Zero Trust |
| 9 | `pdp_deny_count` | số quyết định deny của PDP | OPA | tín hiệu thuần Zero Trust |

### 10.2 Chỉ dùng làm CẬN TRÊN (cần owner thật, PDP hiện không có với vehicle)
`cross_owner_object_count`, `new_user_owner_pair_count` (chị đề xuất), `n_distinct_owners`, `cross_owner_ok_count`, `cross_owner_bytes`.

### 10.3 Loại khỏi mô hình (vẫn báo cáo lý do)
| Feature | Lý do |
|---|---|
| `object_id_sequential_ratio` (chị đề xuất) | luôn bằng 0: attacker đọc 1 object, không có ID tuần tự |
| `resp_bytes_mean` | trùng thông tin với `resp_bytes_sum` |
| `n_kinds` | chỉ phản ánh report hay vehicle, tức khác endpoint, không phải BOLA |
| `err4_count` | luôn bằng 0 với BOLA (đọc lén thành công, trả 200) |

### 10.4 Các bộ feature đem so sánh
| Bộ | Gồm |
|---|---|
| Rule PDP | `pdp_foreign_any > 0` |
| A | 14 feature HTTP theo đề cương (`ml/features_v2.FEATURES_A`) |
| UOP | 9 feature ở 10.1 |
| A + UOP | A + 10.1, **bỏ #1 và #3** vì đã có `A_n_obj` / `A_n_obj_new` |
| A + UOP + owner | thêm 10.2 (cận trên) |
| Từng feature riêng | mỗi feature ở 10.1 |

Mô hình: IForest, LOF, OCSVM (fit trên benign) và XGBoost (tham khảo). Chuẩn hóa bằng QuantileTransformer fit trên tập train.
