# Tiền đăng ký thiết kế A/B cho đợt xác nhận — 16/11/2026

Quyết định kỹ thuật (người dùng ủy quyền chọn phương án sát tiêu chí đề cương nhất); **vẫn cần GVHD xác nhận** trước khi thu
dữ liệu xác nhận. Khóa trước dữ liệu; không đổi sau khi xem kết quả xác nhận.

## Định nghĩa
- **A (đề cương):** 14 đặc trưng HTTP từ Envoy, gồm user–object (`n_obj`, `n_obj_new`, `frac_obj_new`). Đây là mốc "A" của tiêu chí.
- **A_strong (đối chứng bắt buộc):** A + lịch sử đối tượng HTTP 30 phút/2 giờ + 2 cột HTTP-control. Không dùng để chọn.
- **B_CORE (đề cương, trang 6):** số danh tính đích, cặp chưa từng thấy, tỷ lệ PDP từ chối, tỷ lệ/cặp cross-cloud (7 cột).
- **B_PLUS = B_CORE + 5 cột quan hệ cặp workload × tài nguyên** (`ib_*`): chỉ dùng các trường của decision log OPA mà đề cương
  trang 2 liệt kê là log của Zero Trust (bên gọi, bên được gọi, **tài nguyên được yêu cầu**, quyết định PDP). Không dùng quan hệ
  sở hữu, không dùng marker, không đưa nhãn vào PDP. B_PLUS là cách đọc mở rộng của "cặp gọi chưa từng thấy" (điều kiện theo
  tài nguyên), được gọi tên riêng; B_CORE luôn được báo song song.

## Giả thuyết chính (H1) và tiêu chí
Trên tập test **có biến thể chưa thấy (slow-drip, foreign-VIN)**, tách thời gian có buffer, ngưỡng từ calibration (FPR 1%):
1. recall(A+B_PLUS) ≥ 0,80 tại FPR 1%; recall trên biến thể chưa thấy ≥ 0,70;
2. ΔPR-AUC (A+B_PLUS − A) và (A+B_PLUS − baseline luật ngưỡng): CI95 theo khối thời gian không chứa 0;
3. đối chứng âm PR-AUC ≈ base rate.

## Quy tắc giới hạn khẳng định (khóa trước)
- Báo đủ: A, A+B_CORE, A+B_PLUS, A_strong, A_strong+B_CORE, A_strong+B_PLUS; mọi CI; không chọn "người thắng".
- Nếu CI của (A_strong+B_PLUS − A_strong) chứa 0: ghi "đóng góp của B so với lịch sử HTTP mạnh chưa được xác lập"; chỉ khẳng
  định B_PLUS vượt A đề cương.
- Nếu A+B_CORE không vượt A: ghi rõ B đúng chữ đề cương không đạt, đóng góp thuộc về B_PLUS.
- Nếu H1 không đạt: báo kết quả âm theo Bước 4/Mục 7.

## Dữ liệu và việc không được làm
≥100 lượt BOLA độc lập, ≥150h nền qua QA (protocol v4.1, thêm kịch bản foreign-VIN); freeze model/ngưỡng/lịch bằng
`confirmation_plan` + `confirmation_executor`; không dừng tùy ý, không thay thế lượt lỗi. Không dùng B_authz.

## Bằng chứng development (thăm dò, holdout đã xem)
`results/slowdrip-eval-20261116/report.json`: A+B_PLUS − A có CI dương ở cả 3 mốc; B_CORE không bao giờ vượt A; so với A_strong
chỉ tăng nhỏ/không nhất quán. Không phải bằng chứng xác nhận.
