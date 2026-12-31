# G3, chạy thật 24 giờ: quy tắc đếm, viết trước khi bắt đầu

Viết lúc khối 3 đang chạy, trước khi có bất kỳ số liệu nào của khối 4. Không sửa sau khi bắt đầu.

1. **Lưu lượng:** `scripts/bg_start.sh`: người dùng thường `victim01`–`victim12`, các hành vi hợp lệ dễ nhầm (H1–H5, thợ máy dùng chung tài khoản), và hành vi hợp lệ nhưng bị từ chối (N2, bốn tài khoản riêng). Không có tấn công, không có phép thử D nào.
2. **Khoảng tính:** bắt đầu 15 phút sau khi bật lưu lượng, kéo dài tới khi đủ 24 giờ hợp lệ.
3. **Phút bị loại** khi có một trong các dấu hiệu: không có dòng access log nào từ một trong hai cụm; tỷ lệ 5xx của lưu lượng nền trên 5%; bộ ghi cảnh báo ngừng quá 60 giây. Loại thêm 5 phút sau mỗi khoảng hỏng, bằng độ dài cửa sổ của luật và của mô hình. Mọi khoảng bị loại được liệt kê kèm lý do.
4. **Cảnh báo giả của luật:** mỗi lần một luật bảo mật chính thức chuyển sang Alerting cho một chủ thể là một cảnh báo. Vì không có tấn công, mọi cảnh báo đều là cảnh báo giả. Báo riêng từng luật. Không đếm luật báo sức khỏe (`Incident Analyzer — Health Check`, luật báo mất nhật ký, luật báo CronJob im lặng), chỉ liệt kê.
5. **Cảnh báo giả của mô hình:** `final-xgb-20261223` là chính, `h7` để đối chiếu. Dùng ngưỡng, k và thời gian gộp đã đóng băng. Chấm theo lô một lần sau khi đủ 24 giờ. Lịch sử đầu vào gồm mọi nhật ký đã xuất từ 05:59 UTC ngày 23/12; chỉ đếm cửa sổ nằm trong khoảng tính.
6. **Từ chối hợp lệ:** số quyết định `allowed = false` của người dùng, theo lý do. Đây là mẫu số để hiểu con số cảnh báo giả của luật.
7. Báo cáo cả số đếm thật và số quy ra mỗi ngày.
