# Kế hoạch thu bổ sung (viết 11/12/2026, TRƯỚC khi có dữ liệu mới)

Lý do: trong dữ liệu hiện có, người dùng hợp lệ hiếm khi mở đối tượng mới ngoài kịch bản H2, nên một đặc trưng
(`A_frac_obj_new` > ngưỡng) đã tách được tấn công. Kế hoạch này kiểm tra kết quả đó khi giả định trên không còn đúng.
Đây là nghiên cứu bổ sung được thiết kế sau khi đã biết kết quả cũ, và phải được ghi rõ như vậy trong báo cáo.

## Kịch bản mới
- **H5, đọc muộn lần đầu:** người dùng tạo báo cáo, ít nhất 30 phút sau mới đọc lần đầu (không có POST trong cùng cửa sổ).
- Tấn công giữ nguyên ba nhịp độ (dồn dập, chậm, xen kẽ); báo cáo nạn nhân gồm cả loại chủ đã đọc và chưa đọc.

## Khối lượng tối thiểu
- Khoảng 36 giờ hợp lệ có H5: 18 giờ train, 6 giờ validation, 12 giờ test.
- Khoảng 40 lượt tấn công: 20 train/validation (dồn dập), 20 test (chậm, xen kẽ).

## Đánh giá (chốt trước)
- So sánh: luật foreign; foreign hoặc unknown; `A_frac_obj_new`; XGBoost và Random Forest trên A + UOP không PDP.
- Ngưỡng: phân vị 99 và 99,9 của cửa sổ hợp lệ; với mô hình có giám sát dùng điểm out-of-fold.
- Cấu hình ML chọn trên train/validation; test chấm một lần.
- Chỉ số chính: recall theo lượt và cảnh báo nhầm/ngày (cooldown 15 phút), khi che toàn bộ phán quyết.
- "ML hơn đặc trưng đơn" chỉ khi ở cùng phân vị ngưỡng, ML không kém recall theo lượt và có ít cảnh báo nhầm hơn.
- Báo cáo kết quả dù ML thắng hay thua. Dữ liệu và kết quả cũ giữ nguyên.

## Bổ sung (11/12, vẫn TRƯỚC khi thu)
- Đặc trưng mới `new_obj_popularity`: số người dùng khác đã truy cập, lớn nhất trên các đối tượng MỚI với người dùng trong cửa sổ (0 nếu không có). Thêm vào bộ đặc trưng của ML.
- Luật đối chứng hai điều kiện: có đối tượng mới VÀ `new_obj_popularity` >= 1. Nếu luật này ngang ML thì báo cáo là ngang.
- Mô hình được so sánh cả có và không có đặc trưng mới.

## Bổ sung 2 (11/12, vẫn TRƯỚC khi thu): quét nhiều nạn nhân
- 40 lượt: 20 dồn dập (train/validation); test gồm 7 chậm, 7 xen kẽ, 6 `scan` (đọc đối tượng của 4 nạn nhân khác nhau, cách nhau 20 giây).
- `scan` chỉ nằm trong test. Báo cáo riêng recall cho từng kiểu.
- Một nửa ngẫu nhiên số báo cáo nạn nhân được chủ đọc trước khi bị tấn công.
- Code: `tests/campaign_attacks_h5.py`, `tests/campaign_adapter_h5.py`, `tests/campaign_hardbenign_h5.py`.

## Điều kiện dừng
Tối 12/12 chưa có dữ liệu sạch đang chạy thì dừng và nộp bản hiện có.

## Lịch thực tế (ghi lúc bắt đầu chạy khởi động, 11/12 06:42 UTC; chưa có dữ liệu train/test)
- Thư mục: `/home/usr_23521231_gm_uit_edu_vn/Zero-Trust-based-Security-Detection-and-Response/results/campaign-h5-20261211T0642Z`
- Khởi động (loại khỏi phân tích): 11/12 06:42 đến 12:42 UTC.
- Train + validation: 11/12 12:42 đến 12/12 12:42 UTC (validation là 6 giờ cuối); 20 lượt dồn dập.
- Test: 12/12 12:42 đến 13/12 00:42 UTC; 20 lượt chậm, xen kẽ, quét. Nền chạy đến khoảng 13/12 01:42 UTC.
- Nền chạy liên tục, log xuất từng đoạn 30 phút (`tests/campaign_h5_run.py`), khác cách chia khúc của đợt trước.

## Chỉnh trước khi có lượt tấn công nào (11/12 khoảng 07:50 UTC)
- Chia lại vị trí xe và báo cáo cho đều trong từng kiểu test (chậm 4/3, xen kẽ 3/4, quét 3/3). Chỉ đổi trường `workflow`; thời điểm, người tấn công, nạn nhân giữ nguyên. Kế hoạch cũ: `attacks-supp/plan.before-rebalance.json`.

## Code phân tích (viết trước khi có cửa sổ train/val/test)
- `ml/h5_v1.py`, sha256 `37c775a060111e50a7611f40f8e08b5a0d8dd0e575a2aa1c59cf5627249d49aa`, ghi lúc 2026-12-11T07:58:54Z.
- Chạy `dev` (chọn cấu hình trên validation) rồi `final` một lần. Đã chạy thử đường ống trên dữ liệu cũ.
- Chốt thêm: ML chính là cấu hình tốt nhất trên validation; "ML hơn" chỉ tuyên bố chung khi đạt ở cả hai phân vị, so với cả đặc trưng đơn và luật hai điều kiện.
