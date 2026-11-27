# Bổ sung tiền đăng ký: các lát cắt phân tích phụ và xử lý trần điểm số — 18/11/2026

Bổ sung cho `PREREGISTRATION-B-AUTHZ-2026-11-17.md` và `PREREGISTRATION-B-AUTHZ-ADDENDUM-REGIME3-2026-11-17.md` (đã băm, không sửa).
**Không đổi** cách thu dữ liệu, cột đặc trưng, tiêu chí chính H1, cấu hình so sánh hay quy tắc giới hạn khẳng định đã khóa.
Chỉ khai báo trước một danh sách đóng các lát cắt phụ và cách xử lý khi baseline gần trần. Trạng thái: nháp 18/11, chưa băm, chưa chạy đánh giá trên dữ liệu v5.

## 1. Vì sao cần
Thăm dò trên dữ liệu pilot cũ (18 người dùng, 17 object, holdout đã xem) cho A_strong PR-AUC khoảng 0,96 trên biến thể slow-drip chưa thấy. Nếu v5 cũng cho kết quả gần trần,
PR-AUC không còn phân biệt được các cấu hình. Các lát cắt dưới đây được khai báo **trước** khi chạy đánh giá để chúng không bị chọn sau khi thấy số.

## 2. Danh sách đóng các phân tích phụ (không thêm sau khi xem kết quả)
| # | Lát cắt | Định nghĩa (chỉ dùng metadata, không làm đặc trưng) | Mục đích |
|---|---|---|---|
| S1 | Độ dài lịch sử | Chia cửa sổ đủ điều kiện thành ba nhóm bằng nhau theo `hist_sec` (thấp/giữa/cao), cắt trên **tập fit**, áp cho cả ba tập | A_strong dựa vào lịch sử; xem nó giảm thế nào khi lịch sử ngắn |
| S2 | Biến thể | `test_seen` (burst) so với `test_unseen` (slow-drip) | Khái quát hóa sang biến thể chưa thấy |
| S3 | Luồng đọc | `vehicle_location` so với `mechanic_report` (lấy từ kế hoạch đã đóng băng, chỉ để chia nhóm) | Kiểm tra kết quả không do một luồng |
| S4 | Mức bằng chứng | `foreign` / `unknown_only` / `owner_only` và mức mỏng đi 0; 0,3; 0,5 | Đã khóa ở tiền đăng ký chính; liệt kê lại cho đủ |
| S5 | Độ trễ phát hiện | Với mỗi lượt tấn công: thời gian từ request tấn công đầu tiên đến cửa sổ đầu tiên vượt ngưỡng (ngưỡng từ calibration, bước 60 s). Báo trung vị, khoảng, và số lượt không bao giờ bị phát hiện | Đo độ nhanh, không chỉ độ đúng |

**Giới hạn đã biết của S1:** điều kiện đủ điều kiện hiện tại (`eligible_unpaired`, lịch sử tối thiểu 7.200 s) loại cửa sổ có lịch sử ngắn hơn, nên S1 **không** phủ khởi đầu lạnh thực sự.
Báo cáo phải nói rõ điều này và không khẳng định gì về người dùng mới hoàn toàn.

## 3. Chỉ số
- Chính cho các lát cắt: **recall tại FPR 1%** (ngưỡng từ calibration, như tiêu chí chính). PR-AUC là chỉ số phụ.
- Mỗi lát cắt báo số lượt tấn công (đơn vị) và số cửa sổ âm. Lát cắt có dưới 10 lượt tấn công chỉ báo số đếm, **không suy diễn thống kê**.
- CI bootstrap theo khối thời gian như tiêu chí chính; chênh lệch (A+B_AUTHZ − A), (A+B_AUTHZ − A_strong), (A+B_AUTHZ − luật `oa_foreign`).

## 4. Khi baseline gần trần
Nếu trên `test_unseen`, PR-AUC của A_strong ≥ 0,98 thì báo cáo ghi rõ "hiệu ứng trần": chênh lệch PR-AUC không đủ thông tin; kết luận dựa trên recall tại FPR 1%,
các lát cắt S1–S5 và độ trễ. Không đổi tiêu chí chính vì lý do này.

## 5. Quy tắc giới hạn khẳng định (thêm, không thay quy tắc đã khóa)
- Chỉ nói A+B_AUTHZ hơn A_strong nếu khoảng tin cậy dương trên tập test chính (`test_unseen`). Nếu chỉ hơn ở một lát cắt phụ, ghi đúng như vậy, không nâng thành kết luận chung.
- Kết quả lát cắt không được dùng để thay đổi tiêu chí chính, danh sách cấu hình hay cách chia dữ liệu.
- Báo **tất cả** lát cắt đã khai báo, kể cả lát cắt không có lợi cho giả thuyết.

## 6. Việc còn lại trước khi chạy
Băm tài liệu này; GVHD xác nhận; sau đó mới chạy đánh giá một lần theo giao thức.
