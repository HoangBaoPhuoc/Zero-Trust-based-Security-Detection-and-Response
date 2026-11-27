# Báo cáo A vs A+B cho phát hiện BOLA (bản nháp, 14/11/2026)

## 1. Thiết lập

- **Dữ liệu**: cửa sổ 5 phút trượt mỗi 60 giây theo người dùng. Âm: lưu lượng nền N1/N2. Dương: lượt BOLA thật trên crAPI (`crapi_bola.sh`), 135 lượt BOLA, khoảng 150 giờ nền.
- **Chia thời gian có đệm**: fit c0001–c0013, đệm c0014/c0020, calibration c0015–c0018, selection c0021–c0022. Chỉ dùng dương `train:*` để huấn luyện, dương `holdout:*` chỉ để kiểm tra biến thể chưa thấy.
- **Mô hình**: XGBoost (300 cây, lr 0.05, depth 4, min_child_weight 10). Ngưỡng lấy từ phân vị cao của cửa sổ âm trong calibration.
- **A** (đúng đề cương): 14 đặc trưng HTTP từ log Envoy — `n_req, pct_4xx, pct_5xx, n_path, path_entropy, rw_ratio, gap_mean, gap_cv, bytes_sum, bytes_max, rt_p95, n_obj, n_obj_new, frac_obj_new`.
- **B**: đặc trưng chỉ có trong môi trường Zero Trust, lấy từ log OPA và nối với log Envoy bằng `x-request-id`.
  - B_core (7 cột) và B_context (7 cột): cặp workload, tỷ lệ PDP từ chối, cross-cloud.
  - B_workload_object / `ib_*` (5 cột): đối tượng được truy cập qua cạnh workload nào và có mới so với route đó không.

## 2. Kết quả chính thức đã tiền đăng ký (development, selection c0021–c0022)

| Cấu hình | PR-AUC | Recall | FPR |
|---|---:|---:|---:|
| A | 0.9836 | 0.9677 | 0.24% |
| A+B_context (công thức chọn trước) | 0.9807 | 0.9677 | 0.24% |

CI95 của ΔPR-AUC (A+B_context − A) = [-0.0112, 0.0007], chứa 0. Tập chỉ có 31 cửa sổ dương và A đã gần trần.
B_context không có tín hiệu vì BOLA qua BFF đi cùng chuỗi `edge → waf → bff → identity` với lưu lượng thường, và BOLA thành công nên không bị PDP từ chối.

## 3. Phân tích thăm dò mở rộng (đánh giá cuốn chiếu theo thời gian, 90 lượt BOLA, 1167 cửa sổ dương)

**Thăm dò, không phải xác nhận.** Nhóm `ib_*` được chọn sau khi đã xem dữ liệu development. Ngưỡng lấy tại FPR 1% trên các dự đoán âm ngoài mẫu.

| Cấu hình | PR-AUC | Recall tại FPR 1% |
|---|---:|---:|
| A | 0.632 | 0.614 |
| A + HTTP control | 0.796 | 0.753 |
| A_strong (thêm lịch sử đối tượng HTTP) | 0.853 | 0.804 |
| **A + B (`ib_*`)** | **0.913** | **0.916** |
| A + B_core | 0.632 | 0.612 |

Chênh lệch có CI95 theo bootstrap ghép cặp (lượt và khối 2 giờ):

| So sánh | ΔPR-AUC | CI95 |
|---|---:|---|
| (A+B) − A | +0.278 | [0.224, 0.326] |
| (A+HTTPctl+B) − (A+HTTPctl) | +0.115 | [0.089, 0.144] |
| (A+B) − A_strong | +0.058 | [0.008, 0.109] |
| (A_strong+B) − A_strong | +0.012 | [0.006, 0.020] |

Recall theo biến thể: slow-drip holdout 0.39 (A) → 0.90 (A+B); burst gần 1.0 ở cả hai.

**SHAP** (`docs/shap_A_ib5_importance_dev.csv`): B chiếm 31% tổng |SHAP|. `ib_object_crosscloud_rate` đứng thứ 2 (2.17), sau `n_obj` (5.0). Với lượt slow-drip, nó vẫn đứng thứ 2 (1.93).

## 4. Đối chiếu tiêu chí đề cương

| Tiêu chí | Kết quả | Mức bằng chứng |
|---|---|---|
| Recall ≥ 0.80 tại FPR 1% (A+B, BOLA, cửa sổ 5 phút) | 0.916 (rolling), 1.0 (selection) | Development |
| A+B vượt A, CI95 ΔPR-AUC không chứa 0 | +0.278 [0.224, 0.326] | Thăm dò, **đang xác nhận** |
| ≥ 70% recall trên biến thể chưa thấy | 0.90 (slow-drip holdout) | Development |
| Đối chứng âm PR-AUC ≈ base rate | 0.033 so với 0.024 | Development |
| ≥ 100 lượt tấn công, ≥ 150 giờ nền | 135 lượt, 150 giờ (+40 lượt đang thu) | Đạt |

## 5. Giới hạn (nêu rõ trước khi bị hỏi)

1. `ib_*` được chọn sau khi xem dữ liệu development; kết quả mục 3 có thể lạc quan.
2. Cột `ib_object_crosscloud_rate` có thể một phần chỉ là proxy cho "route tới `crapi-identity` ở OpenStack". Đối chứng HTTP control giảm nhưng không xóa tăng cường của B.
3. Với A_strong, B chỉ thêm +0.012 PR-AUC; đóng góp cộng thêm trên baseline mạnh nhất là nhỏ.
4. Shadow N1 24 giờ (ước lượng FPR lưu lượng lành tính) bị bỏ có chủ đích để nhường cluster cho campaign xác nhận; chưa có số FPR từ shadow.

## 6. Sửa đổi so với kế hoạch ban đầu

- B chính đổi từ B_context sang B_workload_object, vì B_context không có tín hiệu cho BOLA (mục 2).
- Xác nhận độc lập: 8 chunk × 4 giờ, BOLA-only, 40 lượt tối thiểu (5 biến thể × 8), công thức khóa hash trước khi chạy (`results/bola-confirmation2-20261114/PREREG.sha256`). Rút từ 100 xuống 40 lượt vì hạn báo cáo; CI sẽ rộng hơn.

## 7. Kết quả xác nhận (điền khi xong)

Chạy bằng `scripts/run_bola_confirmation2.sh`; kết quả ở `results/bola-confirmation2-20261114/evaluation-b/comparison.md`. Hàng chính: `A_base+B_workload_object` so với `A_base`. Báo cáo cả các hàng còn lại, không chọn lại sau khi xem.

_Trạng thái: [ ] đang chờ benchmark · [ ] đang thu · [ ] đã đánh giá_
