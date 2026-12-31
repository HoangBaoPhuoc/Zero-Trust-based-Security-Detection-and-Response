# So sánh thêm mô hình với XGBoost (31/12/2026)

Viết trước khi chạy, nhưng SAU KHI đã biết kết quả của XGBoost (365/384 @2,08/ngày) và Random Forest (362/384 @0,90/ngày).

- XGBoost vẫn là mô hình chính dù kết quả ra sao. Không huấn luyện lại, không chấm lại B2, B1.
- Dữ liệu: 7 đợt, 292.977 cửa sổ, 384 lượt, 16 đặc trưng. Cùng 5 phần theo khối 2 giờ, bỏ khối kề, ngưỡng và k chọn bên trong (4 phần), tối đa 2 báo nhầm/ngày.
- Mỗi mô hình một cấu hình cố định, không dò tham số, không đổi sau khi thấy kết quả:
  - HistGB, ExtraTrees, LogReg, IsolationForest: cấu hình của bảng 7.5 trong khóa luận.
  - DecisionTree: max_depth=6, min_samples_leaf=20, class_weight=balanced.
  - MLP: log1p + chuẩn hóa, (32,16), alpha=1e-3, max_iter=200, early_stopping theo mặc định tắt (một cấu hình của train/train.py).
- IsolationForest chỉ học cửa sổ hợp lệ.
- XGBoost, Random Forest: dùng lại kết quả đã lưu, không chạy lại.
- Báo cáo mọi mô hình đã chạy: lượt bắt được, báo nhầm/ngày, precision, recall, F1 theo cửa sổ, PR-AUC trung bình 5 phần, từng kiểu tấn công, McNemar chính xác so với XGBoost (hiệu chỉnh Holm).
