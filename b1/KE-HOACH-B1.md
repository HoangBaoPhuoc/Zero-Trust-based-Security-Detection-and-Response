# B1: học máy có ích gì khi không còn biết chủ đối tượng

**Trạng thái:** tiêu chí đã được người dùng chốt lúc 24/12/2026 03:53 UTC, trước khi thu; không đổi nữa. Kế hoạch lượt và mã chấm sẽ khóa bằng mã băm sau khi chạy thử đạt, trước lượt chính thức đầu tiên.

## Câu hỏi
Hệ thống chỉ nhớ chủ của báo cáo sửa xe trong 24 giờ. Khi báo cáo cũ hơn bị người khác đọc, kiểm tra quyền không kết luận được. Mô hình cuối phát hiện được bao nhiêu lượt như vậy?

## Thu
- Chạy sau khối 4, cùng cấu hình khối 4, không đổi thời hạn 24 giờ, không chèn log.
- 40 lượt, mỗi lượt 25 phút, tổng 16 giờ 40 phút. Mỗi kiểu 8 lượt: dồn dập, chậm, xen kẽ, quét, đọc một lần.
- Mục tiêu là báo cáo có sẵn, đã hơn 26 giờ, chủ thật lấy từ sổ của bộ sinh lưu lượng. Mỗi báo cáo và mỗi cặp kẻ tấn công–nạn nhân dùng một lần.
- Lưu lượng nền giống khối 4 (người dùng, H1 đến H5, thợ máy). Bộ sinh phải chạy tiếp từ khối 4, không khởi động lại với sổ trống.
- Phần log được xuất phải gồm cả khối 4, để mô hình có lịch sử ai đã mở báo cáo nào.

## Điều kiện trước khi chạy
1. Khối 4 xong; phiên phụ trách hai cụm xác nhận.
2. Lỗi giảm tỉ lệ log gán được người dùng (73,5% xuống 69,5%) đã có nguyên nhân. Nếu lượt đọc đối tượng bị mất người dùng thì chưa chạy.
3. Chạy thử 2 lượt, không tính vào kết quả: OPA phải ghi `unknown` cho mọi lượt đọc.
4. Đĩa máy quản trị đủ cho lần chạy.

## Chấm
Mô hình `train/final-xgb-20261223`, giữ ngưỡng 0,834524 và k = 2. Chấm đúng một lần bằng `b1/score_b1.py`, trên cùng các cửa sổ:
1. chỉ kiểm tra quyền; 2. chỉ học máy; 3. kiểm tra quyền, phần không biết chủ chuyển cho học máy.

Lượt hợp lệ là lượt mà mọi lần đọc mục tiêu đều được ghi `unknown`. Lượt không hợp lệ được liệt kê, không chạy bù sau khi đã xem điểm.

**Tiêu chí chính (đã chốt), phải đạt cả hai:** cách 3 phát hiện ít nhất 27/40 lượt, và không quá 5 cảnh báo giả mỗi ngày trong lúc chạy B1. Mức 27/40 là mức thấp nhất có cận dưới khoảng tin cậy 95% (Wilson) trên 50%. Nếu có lượt không hợp lệ thì vẫn dùng nguyên tắc cận dưới trên 50% cho số lượt hợp lệ còn lại.

**Luôn báo cáo kèm:** kết quả từng kiểu; tách báo cáo đã từng và chưa từng có người khác mở; cảnh báo giả của cả ba cách. Báo cáo kết quả dù đạt hay không.

## Giới hạn biết trước
- Kiểm tra quyền gần như chắc chắn được 0 lượt, vì đó là cách chọn mục tiêu. Điều cần đo là học máy được bao nhiêu.
- Cùng bộ sinh tấn công với các đợt trước, 12 tài khoản, một loại đối tượng.
- Mỗi kiểu 8 lượt, chỉ đủ thấy xu hướng.
- Học máy chỉ cảnh báo, không chặn.
- Trên D7 mô hình có 21 cảnh báo giả mỗi ngày, nên tiêu chí về cảnh báo giả có thể không đạt.
