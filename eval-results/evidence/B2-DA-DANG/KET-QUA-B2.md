# Kết quả B2: bộ kiểm tra mới, đa dạng như bộ huấn luyện

Thu 12:30 UTC 26/12 đến 18:14 UTC 27/12/2026, tính điểm trên cửa sổ 12:30–18:40 UTC (30,17 giờ). Kế hoạch, mã chấm và hai mô hình khóa bằng mã băm lúc 12:15 UTC 26/12, trước lượt đầu tiên. Lúc chấm cả 19 mã băm đều khớp. Chấm một lần, 09:09–09:16 UTC 28/12.

## Kết quả theo tiêu chí đã chốt: ĐẠT
Tiêu chí: XGBoost một mình phát hiện ít nhất 80% lượt hợp lệ **và** không quá 5 cảnh báo giả mỗi ngày. 72/72 lượt hợp lệ. XGBoost phát hiện 61/72 (84,7%), 3,98 cảnh báo giả mỗi ngày.

Tiêu chí tính trên giá trị đo được. Khoảng tin cậy còn rộng: cận dưới của tỷ lệ phát hiện là 74,7% (dưới 80%), cận trên của cảnh báo giả là 9,28 mỗi ngày (trên 5).

## Tám cách phát hiện

| Cách | Phát hiện | KTC 95% (Wilson) | Cảnh báo giả trong 30,17 giờ | Mỗi ngày (KTC 95% Poisson) |
|---|---|---|---|---|
| Chỉ kiểm tra quyền | 48/72 | 55,2–76,5% | 0 | 0,0 (0,0–2,93) |
| Kiểm tra quyền, không rõ chủ thì dùng XGBoost | 69/72 | 88,5–98,6% | 4 | 3,18 (0,87–8,15) |
| Kiểm tra quyền, không rõ chủ thì dùng Random Forest | 70/72 | 90,4–99,2% | 5 | 3,98 (1,29–9,28) |
| Kiểm tra quyền, không rõ chủ thì dùng luật lịch sử | 58/72 | 70,0–88,0% | 0 | 0,0 (0,0–2,93) |
| Kiểm tra quyền, không rõ chủ thì báo mọi lần mở đầu tiên | 68/72 | 86,6–97,8% | 60 | 47,73 (36,42–61,44) |
| **Chỉ XGBoost (phép đo chính)** | 61/72 | 74,7–91,2% | 5 | 3,98 (1,29–9,28) |
| Chỉ Random Forest | 64/72 | 79,6–94,3% | 25 | 19,89 (12,87–29,36) |
| Chỉ luật lịch sử | 42/72 | 46,8–69,0% | 72 | 57,28 (44,81–72,13) |

Mọi lượt được tính là phát hiện đều có cảnh báo trong đúng cửa sổ chứa lần đọc trộm.

## Theo kiểu tấn công

| Kiểu | Kiểm tra quyền | Chỉ XGBoost | Chỉ Random Forest | Quyền + XGBoost | Quyền + luật lịch sử |
|---|---|---|---|---|---|
| Dồn dập | 8/12 | 12/12 | 12/12 | 12/12 | 10/12 |
| Chậm | 8/12 | 12/12 | 12/12 | 12/12 | 10/12 |
| Xen kẽ | 8/12 | 12/12 | 12/12 | 12/12 | 10/12 |
| Quét | 8/12 | 12/12 | 12/12 | 12/12 | 10/12 |
| Đọc một lần | 8/12 | 7/12 | 8/12 | 10/12 | 10/12 |
| Đọc lặp lại | 8/12 | 6/12 | 8/12 | 11/12 | 8/12 |

## Theo loại đối tượng

| Đối tượng | Kiểm tra quyền | Chỉ XGBoost | Chỉ Random Forest | Quyền + XGBoost | Quyền + luật lịch sử |
|---|---|---|---|---|---|
| Vị trí xe | 24/24 | 23/24 | 24/24 | 24/24 | 24/24 |
| Báo cáo mới | 24/24 | 17/24 | 18/24 | 24/24 | 24/24 |
| Báo cáo trên 24 giờ, chủ đã mở | 0/12 | 12/12 | 12/12 | 12/12 | 10/12 |
| Báo cáo trên 24 giờ, chưa ai mở | 0/12 | 9/12 | 10/12 | 9/12 | 0/12 |

## So từng cặp trên cùng 72 lượt (McNemar chính xác)

| So sánh | Chỉ cách đầu bắt được | Chỉ cách sau bắt được | p |
|---|---|---|---|
| XGBoost và Random Forest (đã định trước) | 0 | 3 | 0,25 |
| Quyền + XGBoost và quyền + luật lịch sử (phân tích thêm) | 11 | 0 | 0,00098 |
| Quyền + XGBoost và chỉ kiểm tra quyền (phân tích thêm) | 21 | 0 | < 0,0001 |
| Quyền + XGBoost và quyền + Random Forest (phân tích thêm) | 0 | 1 | 1 |

Hai cặp giữa có p nhỏ, nhưng cả hai được chọn để so sau khi đã xem điểm.

## Cảnh báo giả
- XGBoost: 5, đều là người dùng bình thường (4 tài khoản). Trong các cửa sổ đó họ đọc báo cáo của chính mình; 4/5 xảy ra khi hệ thống không rõ chủ đối tượng.
- Random Forest: 25, trong đó 20 là thợ máy đọc báo cáo khách theo đúng việc. Đứng một mình, Random Forest vượt mức 5 mỗi ngày.
- 37 báo cáo cũ được chính chủ mở lần đầu trong thời gian tính điểm: XGBoost có cảnh báo trong cửa sổ của 1 lần, và cửa sổ đó trùng lượt tấn công B2U063 của cùng tài khoản. Luật "báo mọi lần mở đầu tiên" kêu cả 37.

## Kết luận được phép rút ra
1. Trên dữ liệu mới gồm 6 kiểu, XGBoost đã đóng băng đạt tiêu chí đặt trước.
2. Kiểm tra quyền bắt đủ 48/48 khi còn biết chủ và 0/24 khi không còn biết chủ. Thêm XGBoost cho phần không rõ chủ thì bắt được 21/24 trong số đó, đổi lấy 4 cảnh báo giả.
3. Khác B1, lần này luật lịch sử không thay được học máy: với báo cáo chưa ai mở, luật bắt 0/12, XGBoost 9/12. Đổi lại, luật không có cảnh báo giả nào.
4. Không kết luận được XGBoost hay Random Forest phát hiện tốt hơn (p = 0,25). Khi đứng một mình, Random Forest báo nhầm nhiều hơn vì thợ máy; khi đứng sau kiểm tra quyền thì hai mô hình gần như nhau.

## Giới hạn
- Cùng bộ sinh tấn công và cùng 12 tài khoản với dữ liệu huấn luyện. Kết quả không nói lên khả năng với kẻ tấn công kiểu khác.
- XGBoost một mình yếu ở đọc một lần (7/12) và đọc lặp lại (6/12).
- Mỗi loại báo cáo cũ chỉ 12 lượt; mỗi ô kiểu và đối tượng 2 đến 4 lượt.
- 30 giờ còn ngắn cho cảnh báo giả.
- Log 07:00–11:00 UTC 26/12 (trước B2) không nằm trong đầu vào. Đã xem 430 quyết định OPA trên Loki trong khoảng đó: không có lượt đọc nào vào 32 báo cáo mục tiêu đã định trước hay 46 báo cáo dành cho chủ mở. Lịch sử cũng thiếu 16:12–16:36 UTC 23/12 và 03:53–04:00 UTC 24/12.
- Mã chấm đã chạy thử trên B1 và D7 trước khi khóa, chỉ để kiểm tra mã.
- Học máy chỉ cảnh báo, không chặn.

## Sau khi đo
Kiểm tra trạng thái hai cụm đạt hết, mã băm cấu hình và image giống sau B1 (`he-thong-sau-b2.txt`). MailHog (01:19 UTC) và incident-analyzer (04:03 UTC) bị thiếu bộ nhớ ngày 28/12, sau khi đã hết thời gian tính điểm.
