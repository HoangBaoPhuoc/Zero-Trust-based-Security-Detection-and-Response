# Bổ sung tiền đăng ký: chế độ 3 (khai phá chính sách, không có grant) — 17/11/2026

Bổ sung cho `PREREGISTRATION-B-AUTHZ-2026-11-17.md` (đã băm, không sửa). Không đổi cách thu dữ liệu, không đổi cột `oa_*`, không đổi tiêu chí chính H1.
Chỉ thêm một chế độ phân tích: ML phải tự suy ra "ai được truy cập object nào" từ lịch sử truy cập đã xác thực, khi bằng chứng cấp quyền không dùng được.
Băm riêng: `PREREGISTRATION-B-AUTHZ-ADDENDUM-REGIME3-2026-11-17.sha256`. Trạng thái: nháp 17/11, cần GVHD xác nhận cùng phụ lục (mục 7 của phụ lục).

## Ba chế độ bằng chứng (báo cả ba, không chọn)
1. **Đủ grant** (`oa_*` như thu được): luật `oa_foreign` và ML. Kỳ vọng: luật đủ; báo trung thực.
2. **Grant mỏng đi** (mô phỏng 30%, 50%): `ml/authz_evidence_quality.py`.
3. **Không có grant** (bổ sung này): không dùng `oa_*`; đặc trưng `pm_*` tính nhân quả từ lịch sử truy cập đã xác thực.

## Đặc trưng `pm_*` (5 cột, `ml/policy_mining_features.py`)
Với mỗi cửa sổ 5 phút của một người dùng, chỉ dùng các lần truy cập object của **mọi người dùng** có lần đầu xuất hiện **trước** `window_start`:
`pm_n_obj_other_prior` (số object trong cửa sổ đã từng được người dùng khác truy cập), `pm_frac_obj_other_prior`, `pm_n_first_by_other` (người truy cập đầu tiên
không phải người này), `pm_n_unseen_anywhere`, `pm_max_other_users`. Không đọc nhãn, owner map, `oa_*`, ledger hay marker; test đơn vị kiểm tính nhân quả
(`tests/test_policy_mining_features.py`).

## Cấu hình và so sánh (khóa trước)
A, A+PM, A_strong, A_strong+PM, và luật một điều kiện `rule_pm_other_prior` (`pm_n_obj_other_prior > 0`). Cùng split thời gian, ngưỡng từ calibration (FPR 1%),
CI theo khối thời gian. Câu hỏi: (a) A+PM − A, (b) A+PM − luật, (c) A_strong+PM − A_strong. Báo thêm FPR của luật trên cửa sổ âm.

## Quy tắc giới hạn khẳng định (khóa trước)
- Chỉ khẳng định "ML cần thiết khi không có bằng chứng cấp quyền" nếu A+PM − luật có CI dương **và** luật có FPR đáng kể trên cửa sổ âm.
- Nếu A_strong+PM − A_strong có CI chứa 0 hoặc không nhất quán giữa các mốc: ghi "đóng góp của quan hệ người dùng–object so với lịch sử HTTP chưa được xác lập";
  không nói log Zero Trust tốt hơn lịch sử HTTP.
- Không dùng kết quả chế độ 3 để thay tiêu chí chính H1.

## Bằng chứng thăm dò (dữ liệu cũ 150h, KHÔNG phải xác nhận)
18 người dùng, 17 object; holdout đã được xem. ΔPR-AUC (A+PM − A) CI dương ở cả 3 mốc ([+0,10; +0,26], [+0,015; +0,066], [+0,13; +0,22]); luật đơn điều kiện
có FPR khoảng 0,30 trên cửa sổ âm (PR-AUC 0,06); A_strong+PM − A_strong: [+0,003; +0,024], [−0,106; −0,035], [−0,005; +0,018].

## Sửa mã kèm theo (đã băm trong tiền đăng ký gốc)
`ml/authz_evidence_quality.py` nằm trong `PREREGISTRATION-B-AUTHZ-2026-11-17.sha256` và đã được sửa **trước khi có dữ liệu thu**: bước chọn mẫu
`bola_experiment.eligible` (đòi mỗi `pair_id` có cả benign và attack, chỉ đúng cho thiết kế ghép đôi) được thay bằng `ml/campaign_eligibility.eligible_unpaired`
cho thiết kế đợt thu (đơn vị tấn công đơn lẻ chèn vào nền hỗn hợp). Mọi guard chống rò rỉ khác giữ nguyên (`check_splits`: thứ tự thời gian, buffer, một đơn vị không
vắt qua phân vùng, không trùng cửa sổ; `check_variant_separation`). Không đổi cột, mô hình, ngưỡng hay tiêu chí. Hash của file này trong manifest của bổ sung
này thay cho dòng tương ứng trong manifest gốc (manifest gốc không bị sửa, nên dòng đó hiện lệch có chủ đích). Có test chứng minh lý do:
`tests/test_campaign_eligibility.py` (luật cũ từ chối khung dữ liệu đợt thu) và hai test chạy trọn `evaluate` trên bố cục đợt thu.

## Việc chưa làm
Đánh giá trên dữ liệu v5; GVHD xác nhận; băm (tài liệu này, `ml/policy_mining_features.py`, `tests/test_policy_mining_features.py`).
