# B2: bộ kiểm tra mới, đa dạng như bộ huấn luyện

Viết trước khi thu. Người dùng yêu cầu ngày 26/12/2026: thu thêm dữ liệu đa dạng như bộ dùng để huấn luyện mô hình cuối, không chỉ một kiểu.

## Câu hỏi
Trên dữ liệu mới mà cả hai mô hình chưa từng thấy, XGBoost (mô hình chính) và Random Forest phát hiện được bao nhiêu lượt BOLA và báo nhầm bao nhiêu?

## Thu
- Từ 12:30 UTC 26/12 đến 18:30 UTC 27/12/2026: 72 lượt, mỗi lượt 25 phút, thứ tự ngẫu nhiên.
- 6 kiểu, mỗi kiểu 12 lượt: dồn dập, chậm, xen kẽ, quét, đọc một lần, đọc lặp lại.
- Trong mỗi kiểu: 4 lượt vào vị trí xe, 4 lượt vào báo cáo mới tạo, 4 lượt vào báo cáo đã hơn 24 giờ (hệ thống không còn biết chủ), trong đó 2 lượt vào báo cáo từng được chủ mở và 2 lượt vào báo cáo **chưa ai mở**.
- "Đọc lặp lại" là kẻ tấn công đọc lại đúng đối tượng mình đã đọc ở một lượt trước.
- Lưu lượng bình thường như lúc thu dữ liệu huấn luyện (12 người dùng, H1 đến H5, thợ máy H6, nhiễu bị từ chối N2). Thêm một hành vi mà bộ huấn luyện chưa có: 46 báo cáo cũ hơn 24 giờ được chính chủ mở lần đầu. Hành vi này trông giống đọc trộm nên làm bài kiểm tra khó hơn.
- Báo cáo chưa ai mở được chia ngẫu nhiên cho kẻ tấn công và cho chủ. Đã đối chiếu với nhật ký OPA trên Loki: chưa có lượt mở nào.
- Log thật, không chèn dòng, không đổi cấu hình hay thời hạn 24 giờ.

## Chấm (một lần, bằng `score_b2.py`)
- XGBoost `train/final-xgb-20261223` (ngưỡng 0,834524, k = 2) và Random Forest `results/rf-sosanh-20261226/model` (ngưỡng 0,388647, k = 2). Cả hai đã đóng băng trước khi thu, học trên cùng dữ liệu. Không huấn luyện lại, không đổi ngưỡng.
- **Phép đo chính: XGBoost một mình.** Đạt nếu phát hiện ít nhất 80% số lượt hợp lệ (mức của đề cương) và không quá 5 cảnh báo giả mỗi ngày.
- **XGBoost vẫn là mô hình chính dù kết quả ra sao.** So với Random Forest bằng McNemar chính xác trên từng lượt, kèm cảnh báo giả.
- Báo cáo kèm: tách theo kiểu tấn công và theo loại đối tượng; kiểm tra quyền một mình và kết hợp; hai luật đơn giản; số lần báo nhầm khi chủ mở lần đầu báo cáo cũ; số lượt bắt được trong đúng cửa sổ có lần đọc trộm.
- Lượt hợp lệ: có lần đọc trộm trong log; với báo cáo cũ thì mọi lần đọc phải được OPA ghi `unknown`. Lượt không hợp lệ được liệt kê, không chạy bù sau khi đã xem điểm.
- Báo cáo kết quả dù đạt hay không.

## Giới hạn biết trước
- Cùng bộ sinh tấn công, cùng 12 tài khoản với dữ liệu huấn luyện. Kết quả không nói lên khả năng với kẻ tấn công kiểu khác.
- Mỗi kiểu 12 lượt, mỗi ô kiểu và đối tượng 2 đến 4 lượt: chỉ đủ thấy xu hướng.
- Khoảng 30 giờ nên khoảng tin cậy của cảnh báo giả còn rộng.
- Mã chấm đã chạy thử trên dữ liệu B1 và D7 (đã chấm từ trước) để kiểm tra mã; kết quả thử không dùng cho B2.
