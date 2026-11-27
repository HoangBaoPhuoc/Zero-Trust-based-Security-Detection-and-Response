# Rà soát và sửa thí nghiệm theo đề cương — 15/11/2026

Đối chiếu PDF gốc mục 5–7. Không sửa file đã khóa, không đổi policy, không khởi động lại campaign đang thu.

## Đính chính nguyên nhân

`ml/features_v2.py` cũ trộn HTTP 401/403 vào deny_count/rate và tính nhiều thống kê A từ nhiều nguồn. Đây là lỗi định nghĩa nếu dùng chúng để đại diện HTTP thuần và tỷ lệ PDP từ chối.

Nhưng `ml/ab_features.py` đã tách A từ Envoy và B từ OPA, kèm kiểm thử từ trước phiên này. Do đó nói mọi kết quả xấu hiện tại đều do lỗi trộn nguồn là không đúng. Nhánh tách nguồn cũng chưa chứng minh B cải thiện trên development.

Cặp gọi mới toàn hệ thống bằng 0 sau warmup có thể do topology đã được quan sát hết; không tự động là bug. Đề cương không quy định rõ phạm vi lịch sử. Bản sửa khai báo rõ novelty theo entity; không thay đổi định nghĩa sau khi xem xác nhận. Không đồng nhất việc đọc object lần đầu với có quyền sở hữu object.

## Bản sửa độc lập

- `ml/proposal_ab.py`: A giữ HTTP và quan hệ user–object; primary A+B_proposal chỉ dùng B_CORE (danh tính/cặp workload, OPA deny, cross-cloud). B_context là secondary; B_workload_object không là primary.
- 14 cột A là lựa chọn hiện thực hóa, không phải số cột bắt buộc của PDF. Không xóa đặc trưng A để tạo lợi thế cho B.
- Kiểm tra n_req khớp HTTP canonical, deny_rate có đúng mẫu số decision OPA tường minh; thiếu decision phải là NaN, không tự coi là allow. QA, định danh entity, nhãn không là đặc trưng mô hình.
- Mô hình/ngưỡng chỉ fit/calibrate bằng development train variants; cùng split có buffer, không fit dương holdout. Giữ XGBoost params cũ; không tìm tham số để ép B thắng.
- Giữ cả same-user và user; primary same-user là lựa chọn kiểm shortcut được công bố, không phải một mục bắt buộc trong PDF.
- Báo CI95 A+B−A, CI so baseline, FPR ở ngưỡng calibration, đối chứng âm và audit B hằng/thiếu.
- Ghi hash mã/bảng đầu vào, mô hình/ngưỡng và freeze mới. Xác nhận độc lập phải có toàn bộ cửa sổ sau mốc freeze mới; dữ liệu trước đó chỉ dùng chẩn đoán.

## Chạy lại

```bash
bash scripts/run_proposal_ab_repair.sh
```

Runner kiểm hash cache và extractor, dựng lại bảng từ sự kiện rồi đánh giá, luôn tạo output mới. Không triển khai scorer mới tự động. Các cache có user mapping dùng phép ghép request-ID chung cho A và A+B; đây là đánh giá offline, không chứng minh HTTP-only đã có sẵn user ID hoặc chấm online với cùng độ trễ.

Kết quả lần chạy trực tiếp: `results/proposal-ab-repair-20261115/report.md` và `development.json`. Bảng tái dựng độc lập: `results/proposal-ab-repair-20261115-rebuilt/features/`.

## Giới hạn nghiệm thu

Các chỉ số development không thay kết quả xác nhận: recall ≥80% tại FPR 1%, CI95 ΔPR-AUC dương so A và baseline, recall biến thể chưa thấy ≥70%. Kiểm đủ lượt độc lập/phân bố biến thể, SHAP, shadow thực tế và phạm vi mTLS/PDP/posture vẫn phải báo riêng. Dữ liệu cũ audit có 161 lượt BOLA và 154,17 giờ; không tự suy đợt xác nhận mới cũng đủ 100 lượt hay đủ 150 giờ.

Thí nghiệm đang chạy tiếp tục theo protocol đã khóa của nó. Primary B_workload_object của đợt đó vẫn phải được báo đúng tên là phần mở rộng; không đổi tên hậu nghiệm thành B gốc. Bản sửa mới không làm cho kết quả của nó tự động trở thành xác nhận độc lập của một mô hình vừa huấn luyện sau đó.

## Kiểm tra dấu vết khóa

Bản khóa cũ `results/ab-development-20261114/evaluation/ab-freeze.json` lệch hash ở `tests/candidate_confirmation_workload.sh` (mtime 05:09 UTC ngày 15/11, trước phiên sửa này). Vì vậy bước evaluate A/B cũ sẽ từ chối; không cập nhật hash để che thay đổi. Bản khóa `results/b-directions-20261114/evaluation/freeze.json` và bản khóa mới của thí nghiệm sửa đều hợp lệ. Audit chi tiết nằm ở `results/proposal-ab-repair-20261115/freeze-audit.json`.

Kết quả development cùng tài khoản: A PR-AUC 0,9836; A+B gốc 0,9816; CI95 chênh lệch [-0,0092; 0,0016]. Recall đều 96,77%; FPR A+B 0,1586%. Phạm vi user: A 0,9683; A+B 0,9696; CI vẫn chứa 0. Đây không phải bằng chứng B cải thiện có ý nghĩa; sửa cách chọn cấu hình chính không tạo thêm thông tin cho B.

## Kiểm chứng nguyên nhân bằng mô hình

So sánh trực tiếp booster XGBoost, danh sách cột và ngưỡng của A+B_proposal mới với A+B_core cũ: giống hệt ở cả same-user và user (`prior-core-equivalence.json`). Vì vậy phiên này sửa vai trò cấu hình chính, thêm gate kiểm mẫu số/tách nguồn, protocol và khả năng tái lập; không tuyên bố vừa sửa một bug tính deny còn tồn tại trong nhánh tách nguồn. Các kết quả B_core cũ không thể bị quy hết cho lỗi trộn HTTP/PDP của pipeline legacy.

Đã dựng lại đủ 21 bảng (79.322 cửa sổ) từ cache sự kiện; nội dung giải nén giống hệt bảng tách nguồn đầu vào. 15 kiểm thử qua; bash syntax của runner qua. Bằng chứng: `rebuild-verification.json`.
