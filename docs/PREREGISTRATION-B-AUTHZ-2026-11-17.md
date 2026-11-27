# Tiền đăng ký B_authz cho đợt xác nhận — bản nháp 17/11/2026

Trạng thái: **GVHD đã chốt (sinh viên báo ngày 17/11/2026; cần đính kèm biên bản/email xác nhận vào hồ sơ)**; đã băm sha256 ngày 17/11/2026 (`PREREGISTRATION-B-AUTHZ-2026-11-17.sha256`) và không đổi sau khi thu dữ liệu. Thay thế
`PREREGISTRATION-B-2026-11-16.md` (hướng B_PLUS) cho đợt xác nhận; bản cũ giữ nguyên làm lịch sử.
Mục 1–5 của đề cương không đổi; chỉ điều chỉnh từ Mục 6 trở đi (xem `PHU-LUC-DIEU-CHINH-DE-CUONG-2026-11-17.md`).

## Định nghĩa
- **A (đề cương):** 14 cột HTTP từ access log Envoy, gom theo người dùng: `n_req, pct_4xx, pct_5xx, n_path, path_entropy,
  rw_ratio, gap_mean, gap_cv, bytes_sum, bytes_max, rt_p95, n_obj, n_obj_new, frac_obj_new`. Không có trường Zero Trust nào.
- **B_CORE (đề cương):** 7 cột workload/PDP/cross-cloud. Luôn báo cáo; kỳ vọng gần hằng số trên BOLA.
- **B_AUTHZ (mở rộng, tên riêng):** 6 cột `oa_n_object, oa_n_owner, oa_n_foreign, oa_n_unknown, oa_foreign_rate, oa_unknown_rate`.
  Nguồn: thuộc tính `x-object-authz: <loại>:<owner|foreign|unknown>` do BFF gắn ở hop `bff→backend`, OPA chỉ ghi vào decision log
  (không enforce). Grant chỉ học từ phản hồi 200 của chính chủ (own-list, tạo object); đọc trái phép thành công không tạo grant;
  `unknown` = chưa có bằng chứng, không suy ra deny. Chỉ tin hop `bff→backend`; bản sao do client gửi bị bỏ qua.
- **Luật đối chứng bắt buộc:** `rule_oa_foreign` = `oa_foreign_rate`.
- **A_strong (đối chứng phụ):** A + lịch sử object HTTP 30 phút/2 giờ + 2 cột HTTP-control. Không dùng để chọn.

## Cấu hình báo cáo (không chọn người thắng)
Luật ngưỡng `n_obj`; `rule_oa_foreign`; A; A+B_CORE; A+B_AUTHZ; A_strong; A_strong+B_AUTHZ. Mọi CI.

## Giả thuyết chính (H1) và tiêu chí
Trên tập test có biến thể chưa thấy (slow-drip: 1–2 mã đối tượng mỗi cửa sổ, nhóm holdout `slow` của protocol v5), tách thời gian có buffer, ngưỡng từ calibration (FPR 1%):
1. recall(A+B_AUTHZ) ≥ 0,80 tại FPR 1%; recall trên biến thể chưa thấy ≥ 0,70.
2. ΔPR-AUC (A+B_AUTHZ − A) và (A+B_AUTHZ − baseline luật ngưỡng): CI95 theo khối thời gian không chứa 0.
3. Đối chứng âm (nhãn xáo): PR-AUC ≈ base rate.

## Câu hỏi thứ hai bắt buộc: ML có thêm gì so với luật?
Báo (A+B_AUTHZ − rule_oa_foreign) cùng CI, **theo trạng thái bằng chứng** (`foreign`, `unknown_only`, `owner_only`) và với
**bằng chứng mỏng đi** (tỷ lệ demote sang `unknown`: 0; 0,3; 0,5; `ml/authz_evidence_quality.py`, seed cố định). Các mức 0,3 và 0,5 là
mô phỏng, ghi rõ như vậy; mức 0 là bằng chứng đúng như thu được.

## Quy tắc giới hạn khẳng định (khóa trước)
- Nếu A+B_AUTHZ không hơn `rule_oa_foreign` (CI chứa 0) ở mức 0: ghi "giá trị nằm ở bằng chứng cấp quyền của lớp Zero Trust, không ở mô hình".
- Nếu mô hình chỉ hơn luật khi bằng chứng mỏng đi: chỉ khẳng định điều đó, nói rõ là mô phỏng.
- Nếu A+B_CORE không hơn A: ghi B nguyên bản không đạt; đóng góp thuộc B_AUTHZ.
- Nếu H1 không đạt: báo kết quả âm theo Bước 4/Mục 7.
- crAPI không có chia sẻ/ủy quyền trên các object này, nên `foreign` ≈ trái quyền; không suy rộng sang hệ có chia sẻ.
- Phạm vi của B_AUTHZ: chỉ request **đọc** object (vehicle location, mechanic report). Tấn công tạo report cho VIN của người khác (POST `contact_mechanic`,
  VIN trong body) **ngoài phạm vi** thuộc tính này; không đưa vào tập chính và không khẳng định phát hiện được.

## Độc lập nhãn
Nhãn lấy từ ledger của collector (nguồn gốc request); thuộc tính lấy từ sổ runtime của BFF. Không nạp owner map/ledger của bộ sinh nhãn, marker,
pair/run ID làm đặc trưng. Báo độ phủ thuộc tính theo nhãn (`object_authz_features.label_audit`).

## Dữ liệu và việc không được làm
≥100 lượt BOLA độc lập, ≥150 giờ nền hợp lệ (protocol v5, hai workflow đọc: vehicle location và mechanic report); freeze mô hình/ngưỡng/lịch trước khi thu; không dừng tùy ý,
không thay thế lượt lỗi, không tối ưu trên dữ liệu xác nhận. Không cộng giờ của các generator song song thành "giờ nền".

## Trạng thái hạ tầng (17/11)
BFF live `ztlab/bff:authz-20261116` (rollback `ztlab/bff:repair-20261116-2`), smoke đạt: `owner/foreign/unknown` ghi đúng, header giả mạo bị ghi đè,
kết quả OPA vẫn `True` (`results/b-authz-rollout-20261116/evidence-20261117.md`). Chưa có dữ liệu ML cho nhánh này.

## Việc chưa làm trước khi khóa
GVHD xác nhận bằng văn bản; chạy lại live bản sửa `warmup_community()` (BFLA GET admin và test deny/chaos đã sửa và kiểm live 17/11);
băm tài liệu này cùng lược đồ cột và mã `ml/object_authz_features.py`, `ml/object_authz_experiment.py`, `ml/authz_evidence_quality.py`.
