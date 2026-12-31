# So sánh bổ sung Random Forest với XGBoost (26/12/2026)

Viết trước khi chạy. Đây là phân tích **sau khi đã biết** kết quả của XGBoost (365/384 lượt, 2,08 báo nhầm/ngày; B1 40/40, 0 báo nhầm).

- **XGBoost vẫn là mô hình chính dù kết quả ra sao.**
- Random Forest: 200 cây, `min_samples_leaf=5`, `random_state=0`, đúng cấu hình của bảng 7.5 trong khóa luận. Không dò tham số, không thử cấu hình khác sau khi thấy kết quả.
- Phép so chính: 7 đợt thu, 384 lượt, 16 đặc trưng, kiểm định chéo 5 phần theo khối 2 giờ, bỏ khối kề, ngưỡng và k chọn bên trong với tối đa 2 báo nhầm/ngày. Cùng dữ liệu và cùng cách chia phần với XGBoost.
- Báo cáo: tổng số lượt bắt được, báo nhầm/ngày, từng đợt thu, từng kiểu tấn công; kiểm định McNemar chính xác hai phía trên từng lượt.
- Phép so phụ: một Random Forest học từ cả 7 đợt bằng cùng quy trình, đóng băng rồi chấm một lần trên các cửa sổ B1. XGBoost đã đạt 40/40 ở đó nên phép này không thể cho thấy Random Forest tốt hơn.
