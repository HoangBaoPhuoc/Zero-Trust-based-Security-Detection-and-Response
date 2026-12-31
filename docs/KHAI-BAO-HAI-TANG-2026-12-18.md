# Khai báo phân tích phụ: phát hiện hai tầng trên H6 (18/12/2026)

Viết khi H6 đang thu giai đoạn test và **chưa chấm** (chưa có `train/h6/results/test.csv`), chưa xem dữ liệu test.
Đây là phân tích phụ. Tiêu chí chính của H6 (`train/h6.py`) giữ nguyên. Mã: `ml/two_tier.py`.

## Câu hỏi
Khi phán quyết Zero Trust (`foreign`) bắt trước, luật lịch sử và XGBoost đã đóng băng bổ sung được thêm gì,
ở các mức thiếu phán quyết khác nhau?

## Cấu hình
A: chỉ foreign. B: chỉ luật lịch sử. C: luật lịch sử + XGBoost (đúng như H6). D: A hoặc B. E: A hoặc C.
F: E, nhưng tầng 2 bỏ cảnh báo khi mọi đối tượng đáng ngờ trong cửa sổ có phán quyết `owner`.
Mô hình `XGBoost-rule_ML` đã đóng băng; không train, không chỉnh ngưỡng.

## Thiếu phán quyết
p = 0, 25, 50, 75, 100 %: che mọi phán quyết của một phần p đối tượng, 5 lần ngẫu nhiên, lấy trung bình.
p = 0 nghĩa là giữ nguyên phán quyết thu được (bản thân nó có thể đã có `unknown`).
Dùng phán quyết gốc của PDP, không dùng bản khôi phục từ log.

## Đọc kết quả (cố định trước)
- ML "bổ sung cho hai tầng luật" ở mức p nếu E bắt nhiều lượt hơn D; luôn báo kèm cảnh báo nhầm/ngày của E và D.
- Cũng báo E so với A (tổng phần tầng 2 thêm vào).
- F so với E chỉ báo số, vì dữ liệu có thể không có tình huống chủ sở hữu bị báo nhầm.
- Báo mọi mức p và mọi cấu hình, kể cả khi ML không bổ sung gì.
- Nếu H6 bị kết luận không hợp lệ (validity) thì phân tích này cũng không được dùng.

## Hạn chế
Che bằng chứng là mô phỏng. Phán quyết chạy shadow, chưa chặn. Tấn công giả lập. XGBoost được chọn sau khi đã xem
kết quả các đợt trước. Phán quyết `foreign` gần trùng nhãn tấn công trên dữ liệu này.
