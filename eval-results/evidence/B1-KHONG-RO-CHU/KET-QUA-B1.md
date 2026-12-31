# Kết quả B1: học máy khi không còn biết chủ báo cáo

Chạy 13:30 UTC 25/12 đến 05:51 UTC 26/12/2026, tính điểm trên cửa sổ 13:30–06:10 UTC (16,67 giờ). Kế hoạch, mã chấm và mô hình khóa bằng mã băm lúc 13:08 UTC 25/12, trước lượt đầu tiên. Lúc chấm mọi mã băm đều khớp.

## Kết quả theo tiêu chí đã chốt: ĐẠT
Tiêu chí: cách 3 phát hiện ít nhất 27/40 lượt **và** không quá 5 cảnh báo giả mỗi ngày.

| Cách | Phát hiện | KTC 95% (Wilson) | Cảnh báo giả trong 16,67 giờ | Mỗi ngày (KTC 95% Poisson) |
|---|---|---|---|---|
| 1. Chỉ kiểm tra quyền | 0/40 | 0–8,8% | 0 | 0 (0–5,3) |
| 2. Chỉ học máy | 40/40 | 91,2–100% | 0 | 0 (0–5,3) |
| 3. Kiểm tra quyền, không rõ chủ thì dùng học máy | 40/40 | 91,2–100% | 0 | 0 (0–5,3) |

- Từng kiểu, cách 2 và 3: dồn dập 8/8, chậm 8/8, xen kẽ 8/8, quét 8/8, đọc một lần 8/8. Cách 1: 0/8 ở mọi kiểu.
- 40/40 lượt hợp lệ: OPA ghi `unknown` cho mọi lượt đọc mục tiêu (`check-unknown-chinh-thuc.txt`).
- Mục tiêu đã từng có người khác mở: 40/40. Chưa từng có ai khác mở: 0/0, **không đo được** vì kế hoạch chỉ chọn báo cáo mà chủ đã mở.
- Mô hình `final-xgb-20261223`, ngưỡng 0,834524, k = 2, SHA-256 `9a8082f0…4b250b`.

## So với luật đơn giản (phân tích thêm SAU khi đã xem điểm)
Tính trên đúng các cửa sổ đã chấm, không chạy lại mô hình (`so-sanh-luat.json`).

| Cách | Phát hiện | Cảnh báo giả | Mỗi ngày |
|---|---|---|---|
| Kiểm tra quyền, không rõ chủ thì dùng học máy (cách 3) | 40/40 | 0 | 0 |
| Kiểm tra quyền, không rõ chủ thì dùng luật lịch sử | 40/40 | 0 | 0 |
| Kiểm tra quyền, không rõ chủ thì báo mọi lần mở đầu tiên | 40/40 | 8 | 11,5 |
| Kiểm tra quyền, không rõ chủ thì báo hết | 40/40 | 154 | 221,7 |
| Chỉ luật lịch sử | 40/40 | 50, đều là tài khoản thợ máy | 72,0 |
| Chỉ học máy (cách 2) | 40/40 | 0 | 0 |

Luật lịch sử: báo khi một người lần đầu mở báo cáo mà người khác đã từng mở.

## Kết luận được phép rút ra
1. Khi hệ thống không còn biết chủ báo cáo, kiểm tra quyền không phát hiện được lượt nào, còn học máy phát hiện 40/40.
2. **Không kết luận được học máy hơn luật đơn giản trong tình huống này:** luật lịch sử đặt sau kiểm tra quyền cho cùng kết quả.
3. Khi không có kiểm tra quyền đứng trước, học máy có lợi hơn luật lịch sử: 0 so với 50 cảnh báo giả, vì mô hình không báo nhầm thợ máy.

## Giới hạn
- Cả 40 mục tiêu đều đã được chủ mở trước đó, là trường hợp dễ cho cả mô hình lẫn luật lịch sử. Trong lần chấm H7, cả 3 lượt mà mô hình H7 bỏ sót đều là đọc một lần vào báo cáo chưa ai mở. Không dùng 40/40 cho trường hợp này.
- 0 cảnh báo giả trong 16,67 giờ vẫn cho cận trên 5,3 mỗi ngày. Trong 24 giờ của khối 4, cùng mô hình có 3 cảnh báo giả.
- Cùng bộ sinh tấn công với các đợt trước, 12 tài khoản, một loại đối tượng, mỗi kiểu 8 lượt. Mô hình đã học từ chính bộ sinh này.
- Lịch sử đưa vào mô hình thiếu 16:12–16:36 UTC ngày 23/12 (sự cố Loki) và 03:53–04:00 UTC ngày 24/12. Cả 40 mục tiêu vẫn có lượt mở của chủ trong log còn lại.
- Học máy chỉ cảnh báo, không chặn.

## Ghi chú khi chấm
Lần chạy lệnh chấm đầu (06:39 UTC) dừng ở bước tạo thư mục kết quả vì `evidence/B1` đã có, là bằng chứng mục B1 của báo cáo chính. Lần đó không in và không ghi điểm nào. Lần hai (06:43 UTC) cùng lệnh, cùng đầu vào, cùng mã, chỉ đổi thư mục ghi (`lan-cham.txt`).
