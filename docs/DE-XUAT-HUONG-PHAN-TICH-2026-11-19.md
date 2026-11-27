# Dự thảo: chuyển sang hướng phân tích (19/11/2026)

Trạng thái: DỰ THẢO để bàn với GVHD, chưa nộp, chưa thay đổi cluster hay file đã freeze.
Tên đề tài: giữ nguyên. Mục 1, 2, 4, 5 của đề cương gốc: giữ nguyên.

## Thay đổi cốt lõi

Bỏ giả thuyết "mô hình có đặc trưng Zero Trust (B) hơn mô hình không có (A)" (H1) và mọi so sánh
"ML có ZT vs ML không có ZT". Đề tài trả lời câu hỏi của Mục 3 theo kiểu phân tích:
nhật ký danh tính và ủy quyền cho thấy gì về BOLA, phát hiện được đến đâu, và giới hạn ở đâu.
Mọi câu hỏi dưới đây đều có đáp án đo được, kể cả khi đáp án là "không" hoặc "hòa".

## Đóng góp riêng của Zero Trust (trục chính, thay cho so sánh ML có/không ZT)

Không claim "tín hiệu BOLA chỉ có ở Zero Trust": dữ liệu cho thấy tín hiệu nằm ở lịch sử
user–object và hệ thống không ZT có log theo user vẫn dựng được. Claim bảo vệ được là về NĂNG LỰC:
không có ZT thì phải sửa code từng service, hoặc không có điểm để phản ứng.

- E1 Định danh người dùng đồng đều ở tầng hạ tầng, không sửa app. Đo: tỉ lệ request gán được
  user theo nguồn (dev: Envoy 0%, BFF 4,7%, OPA 100%; phải đo lại trên dữ liệu hợp lệ).
- E2 Chuỗi bằng chứng cảnh báo đã xác thực: user, workload (SPIFFE), object, verdict PDP từng hop.
  Đo: tỉ lệ cảnh báo dựng lại đủ chuỗi. CHƯA đo; báo đúng tỉ lệ đạt được.
- E3 Điểm thực thi tập trung (PDP) để phản ứng. Đo bằng phát lại offline: nếu PDP chặn tại thời
  điểm cảnh báo thì bao nhiêu object bị lộ được bảo vệ (không chặn thật, giữ đúng phạm vi).
- Phép thử xác định (Mục 7 gốc): BFLA, lateral movement, thiết bị không đạt posture bị chặn tại PDP.
- Chưa đo được: đóng góp của hybrid-cloud và device posture (lab một chứng chỉ thiết bị).
ML là bộ phát hiện đặt trên nền E1–E3; kết quả ML hòa với luật không làm mất đóng góp ZT.

## Mục 3 – Mục tiêu cụ thể (thay thế các gạch đầu dòng 3–4)

- Phân tích khả năng quan sát: mỗi nguồn nhật ký (Envoy access log, OPA decision log, BFF audit)
  cho phép gán được bao nhiêu request vào người dùng, đối tượng và quyết định ủy quyền.
- Mô tả dấu vết hành vi của BOLA (burst, slow-drip, interleave) so với truy cập hợp lệ,
  gồm cả chủ xe đọc xe của chính mình ở nhịp như tấn công.
- Xây dựng và đánh giá mô hình XGBoost trên nhật ký ủy quyền; so với luật ngưỡng (baseline của
  đề cương) và luật quyền sở hữu đơn giản; xác định ML cần thiết trong điều kiện nào.
- Đánh giá theo tiêu chí vận hành (độ trễ phát hiện, số object bị lộ trước cảnh báo, số cảnh
  báo sai mỗi ngày) và độ bền trước biến thể chưa thấy, kèm kiểm tra shortcut learning và SHAP.
- Cảnh báo kèm bằng chứng ở shadow mode (giữ nguyên Bước 5).

## Mục 6 – Phương pháp (thay Bước 2 và Bước 4; Bước 1, 3, 5 giữ nguyên)

Bước 2 – Dữ liệu và đặc trưng. Cửa sổ 5 phút trượt 1 phút theo thực thể (giữ nguyên).
Đặc trưng nhóm theo nguồn: (i) lưu lượng HTTP, (ii) lịch sử người dùng–đối tượng,
(iii) quyết định/quyền sở hữu từ PDP, (iv) hạ tầng ZT (SPIFFE, PDP deny, cross-cloud, thiết bị).
Nhóm được dùng để phân tích đóng góp (ablation mô tả), không để kiểm định "có ZT hơn không có".

Bước 4 – Phân tích và đánh giá.
- RQ1 Quan sát: bảng độ phủ định danh theo nguồn nhật ký (số đo, không phải giả thuyết).
- RQ2 Dấu vết: so sánh phân phối đặc trưng giữa BOLA theo từng biến thể và truy cập hợp lệ.
- RQ3 Phát hiện: luật ngưỡng (5 luật khai báo trước) vs luật quyền sở hữu vs XGBoost; báo
  recall tại FPR 1%, PR-AUC, CI bootstrap theo khối thời gian; ba mức bằng chứng
  (đủ / mỏng mô phỏng / không có).
- RQ4 Vận hành và độ bền: chỉ số vận hành trên mỗi lượt tấn công; test biến thể chưa thấy; đối
  chứng âm; SHAP.
Kết quả hòa hoặc âm (ví dụ luật quyền sở hữu ≈ ML, nhóm hạ tầng ZT không mang tín hiệu) được
báo cáo thành mục riêng.

## Mục 7 – Kết quả mong đợi (đề xuất chỉnh; cần GVHD đồng ý, Mục 7 gốc cho phép "rà soát lại")

- Hạ tầng, dữ liệu (≥100 lượt tấn công, ≥150 giờ nền), độ trễ ≤20 ms p99: giữ nguyên.
- Phân tích: có bảng độ phủ định danh theo nguồn nhật ký và mô tả dấu vết cho từng biến thể.
- Mô hình: báo cáo recall tại FPR 1% (kèm CI) cho luật ngưỡng, luật quyền sở hữu và XGBoost;
  mục tiêu là XGBoost vượt luật ngưỡng với CI của chênh lệch PR-AUC không chứa 0.
  Ngưỡng 0,80 / 0,70 chuyển thành mức tham chiếu, báo đạt hay không và giải thích.
- Vận hành: có số đo độ trễ phát hiện, object bị lộ, báo nhầm mỗi ngày.

## Điều thừa nhận trước hội đồng

- Chỉ một ứng dụng (crAPI), khoảng 12–15 người dùng, một chứng chỉ thiết bị.
- Quyền sở hữu do BFF học từ phản hồi của chính chủ, không phải nguồn sự thật độc lập.
- Số đo trên dữ liệu dev (recall OPA-log 0,64–0,75 tại FPR ~1%) là thăm dò, chưa có CI;
  phải đo lại trên dữ liệu thu hợp lệ.
- Chưa có bằng chứng ML hơn luật đồ thị; nếu hòa thì kết luận là hòa.
