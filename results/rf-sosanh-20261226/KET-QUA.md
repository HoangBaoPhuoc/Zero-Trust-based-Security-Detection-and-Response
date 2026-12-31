# Random Forest so với XGBoost (26/12/2026)

So sánh bổ sung, làm sau khi đã biết kết quả của XGBoost. Kế hoạch và cấu hình khóa bằng mã băm trước khi chạy (`KHOA-TRUOC-KHI-CHAY.sha256`). Không dò tham số. XGBoost vẫn là mô hình chính.

## Trên 7 đợt thu gộp lại (384 lượt, kiểm định chéo 5 phần theo khối 2 giờ)

| | XGBoost | Random Forest |
|---|---|---|
| Bắt được | 365/384 (95,1%) | 362/384 (94,3%) |
| Báo nhầm trong 17,8 ngày | 37 (2,08/ngày) | 16 (0,90/ngày) |
| PR-AUC, trung bình 5 phần (tính thêm, không có trong kế hoạch) | 0,887 | 0,887 |

Trên từng lượt: 356 lượt cả hai cùng bắt, 9 lượt chỉ XGBoost bắt, 6 lượt chỉ Random Forest bắt, 13 lượt cả hai bỏ sót. McNemar chính xác p = 0,61: chưa thấy khác biệt về khả năng phát hiện.

| Đợt thu | XGBoost | báo nhầm/ngày | Random Forest | báo nhầm/ngày |
|---|---|---|---|---|
| H5 | 40/40 | 3,75 | 40/40 | 0 |
| H5b | 29/32 | 3,85 | 30/32 | 0 |
| H6 | 96/100 | 3,24 | 96/100 | 0,72 |
| H7 | 48/54 | 3,63 | 44/54 | 0,91 |
| env1 | 50/50 | 0 | 49/50 | 4,51 |
| env2 | 55/59 | 2,13 | 57/59 | 0,15 |
| v1120 | 47/49 | 0,43 | 46/49 | 0 |

| Kiểu | XGBoost | Random Forest |
|---|---|---|
| Dồn dập | 193/199 | 195/199 |
| Chậm | 67/73 | 65/73 |
| Xen kẽ | 67/68 | 67/68 |
| Quét | 24/24 | 24/24 |
| Đọc một lần | 8/11 | 8/11 |
| Đọc lặp lại | 6/9 | 3/9 |

## Trên B1 (40 lượt, 16,67 giờ)
Cả hai mô hình 40/40, 0 báo nhầm. Trước khi chấm, cùng đoạn mã cho lại đúng điểm XGBoost đã ghi (lệch dưới 1e-7). Random Forest học trên đúng các cửa sổ huấn luyện của mô hình chính.

## Đọc thế nào
- Phát hiện ngang nhau. Random Forest báo nhầm ít hơn ở 6/7 đợt thu, nhiều hơn ở env1.
- Báo nhầm hay dồn cụm theo đợt thu, nên không coi 0,90 và 2,08 là khoảng cách chắc chắn.
- Không được viết XGBoost là mô hình tốt nhất.
