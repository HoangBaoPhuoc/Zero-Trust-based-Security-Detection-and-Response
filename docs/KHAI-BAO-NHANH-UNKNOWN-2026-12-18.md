# Khai báo phân tích phụ: ML cho nhánh unknown trên H6 (18/12/2026)

Viết khi H6 đang thu giai đoạn test và chưa chấm (chưa có `train/h6/results/test.csv`), chưa xem dữ liệu test.
Phân tích phụ, không đổi tiêu chí chính của H6. Mã: `ml/unknown_branch.py` (dùng `detect` trong `ml/ownership_first.py`).

## Quy trình
foreign: cảnh báo. owner: không cảnh báo. unknown: luật lịch sử, thêm XGBoost `rule_ML` đã đóng băng (cùng ngưỡng, k).
Xét lại: khi biết chủ của đối tượng, lượt unknown trước đó của người khác được báo muộn.

## Cấu hình
1 luật (foreign + luật lịch sử trên unknown). 2 = 1 + XGBoost trên unknown. 3 = 1 + xét lại. 4 = 2 + xét lại.

## Thiếu phán quyết
p = 0, 25, 50, 75, 100 %, hai kiểu che: theo request và theo đối tượng; 5 lần ngẫu nhiên, lấy trung bình.

## Đọc kết quả (cố định trước)
- ML bổ sung ở mức p nếu cấu hình 2 bắt nhiều lượt hơn cấu hình 1; luôn kèm cảnh báo nhầm/ngày của cả hai.
- Xét lại có ích nếu cấu hình 3 bắt nhiều hơn 1; báo muộn không tính là phát hiện kịp thời, độ trễ chưa được đo.
- Báo mọi mức, mọi cấu hình. Validity của H6 không đạt thì không dùng.

## Hạn chế
Che bằng chứng là mô phỏng. Giả định một đối tượng một chủ, không chia sẻ. Chưa chạy trực tuyến. Tấn công giả lập.
Số trên H5b (chế độ `old`) là thăm dò: kết quả H5b đã biết, XGBoost được train lại không có H5b với ngưỡng 99,9.
