# B1: chạy thử trước khi khóa

- 25/12/2026, 12:41–12:57 UTC: 2 lượt (quét 4 báo cáo, đọc một lần), không tính vào kết quả. Cả 2 lượt đạt kiểm tra của bộ chạy.
- OPA ghi `unknown` cho 5/5 lượt đọc (`check_unknown.py`). Mã trích nhật ký của `score_b1.py` cũng cho `unknown` 5/5 và đủ tên người dùng. Chưa chấm mô hình trên lượt thử nào.
- Sửa trước khi khóa: `attacks_b1.py` có thêm `--smoke` để lượt chính thức không dùng lại cặp và báo cáo của lượt thử; thêm một bài kiểm tra. `KE-HOACH-B1.md`, `score_b1.py`, `adapter_b1.py` giữ nguyên như lúc chốt tiêu chí.
- Bộ sinh lưu lượng chạy tiếp từ khối 4, không khởi động lại, gồm cả phần nhiễu N2 trên 4 tài khoản riêng như khối 4.
- Lúc lập kế hoạch: 64 báo cáo, cái nào cũng đã được chính chủ đọc hơn 26 giờ trước lượt đọc trái phép.
