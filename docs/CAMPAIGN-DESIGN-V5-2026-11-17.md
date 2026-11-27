# Thiết kế đợt thu B_authz — bổ sung cho tiền đăng ký, 17/11/2026

Bổ sung (không thay đổi) `PREREGISTRATION-B-AUTHZ-2026-11-17.md`, vốn đã được băm. Tài liệu này chỉ cụ thể hóa cách thu và cách chia theo thời gian
mà tiền đăng ký đã khai báo ("tách thời gian có buffer", biến thể slow-drip chưa thấy, hai workflow đọc). Băm riêng: `CAMPAIGN-DESIGN-V5-2026-11-17.sha256`.

## Đơn vị tấn công và tính độc lập
- 12 actor `victim01…victim12` (user thường, mỗi người đúng 1 xe, đã kiểm live 17/11). Đơn vị = một cặp **có thứ tự** (kẻ tấn công → nạn nhân), 132 cặp,
  **mỗi cặp đúng một lần**, không lặp, không thay thế. Lặp một cặp không phải một ca quyền-object độc lập.
- Mỗi đơn vị: phiên BFF mới cho kẻ tấn công (vai trò user thường xác minh từ audit đăng nhập BFF), dashboard setup, washout 360 giây, rồi 4 lần đọc object
  của nạn nhân với nhịp của biến thể (burst 2/2/2 giây, slow 60/60/60 giây). Workflow `vehicle_location` hoặc `mechanic_report` (nạn nhân tạo report
  bằng phiên của chính họ, kẻ tấn công đọc report đó). Nguồn gốc (origin) là `attack` theo cấu tạo; kết quả (outcome) được xác minh và lưu riêng.
- Mỗi kẻ tấn công thực hiện 11 đơn vị, cách nhau hơn nhiều so với buffer lịch sử 7.500 giây. Các đơn vị chạy tuần tự (executor chạy từng đơn vị).
- Cần ≥100 đơn vị được xác minh trong 132 (executor không cho thử lại hay thay thế), tức tối đa 32 đơn vị được phép lỗi.

## Chia theo thời gian (khóa trước)
| Khối | Vòng | Đơn vị | Biến thể | Vai trò |
|---|---|---|---|---|
| fit | 0–3 | 48 | burst | huấn luyện (dương: burst; âm: toàn bộ nền trong khối) |
| calibration | 4 | 12 | burst | ngưỡng tại FPR 1% từ cửa sổ âm |
| test_seen | 5 | 12 | burst | test biến thể đã thấy |
| test_unseen | 6–10 | 60 | slow (holdout) | test biến thể chưa thấy |

Giữa các khối có khoảng đệm ≥ 7.500 giây (thực tế thêm 8.000 giây). Biến thể slow chỉ xuất hiện trong khối test_unseen, không có trong fit hay calibration.
Hạn chế đã biết: slow chỉ nằm ở cuối đợt nên biến thể bị lẫn với thời gian; so sánh A với A+B được làm trong cùng khối test nên không bị ảnh hưởng, nhưng không thể
tách riêng "slow" khỏi "giai đoạn cuối". Phải nêu trong báo cáo.

## Nền
Tối thiểu 150 giờ nền theo đồng hồ thật, hợp khoảng thời gian (cửa sổ kế hoạch 160 giờ), liên tục, gồm ba kịch bản `load`, `n1_hard_benign`, `n2_noise`
và lời gọi own-list định kỳ của mọi actor (để sổ grant của BFF luôn có chủ xe). Giờ nền là đồng hồ thật, không cộng giờ của các bộ sinh song song.
Nền và tấn công chạy **đồng thời** (cố ý); `matched_bola_v2.ensure_isolation` được vá lúc chạy để chỉ cấm bộ sinh ngoài nhóm campaign
(`campaign_background_v5.py`, `crapi_load_n1.sh`, `crapi_noise_n2.sh`). Không sửa file đóng băng.

## Điều chưa xác lập (không được tuyên bố)
- Độc lập thống kê ngoài các reset đã khai báo (phiên mới, washout, vai trò, tiếp xúc lần đầu); CI tính theo khối thời gian.
- Tỷ lệ `foreign` so với `unknown` của thuộc tính B_authz: phụ thuộc nền có own-list định kỳ; báo cáo theo từng trạng thái.
- Adapter chưa được chạy live; mới có unit test với client giả (xem `tests/test_campaign_adapter_v5.py`). Cần một lượt thử ngắn trước khi khóa.
- Nghiệm thu dữ liệu (`confirmation_executor accept`) và QA phủ log chưa chạy.

## Tệp thuộc thiết kế này
`tests/campaign_plan_v5.py`, `tests/campaign_adapter_v5.py` và hai tệp test tương ứng; sinh lịch: `python3 tests/campaign_plan_v5.py --start <epoch> --out <plan.json>`
(kèm `.victims.json` và `.split.json`).
