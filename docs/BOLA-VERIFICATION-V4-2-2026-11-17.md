# Kiểm report BOLA — 17/11/2026

V4 trước đây xác minh VIN của response report nhưng không đối chiếu report ID trả về. Response của report khác cùng VIN có thể bị tính là đọc đúng object. Đây là lỗi trong kiểm chứng outcome, chưa chứng minh dữ liệu lịch sử thực sự gặp lỗi đó.

`tests/thesis_collection_v4.py` hiện yêu cầu response 200 có report ID hợp lệ khớp object yêu cầu, VIN khớp fixture và email chủ sở hữu khớp fixture. Thiếu/sai các trường này trở thành `unverified_response`, làm QA thất bại. Cả bước ghi ledger và replay đều dùng kiểm mới. Origin của request và outcome vẫn tách riêng; request trái quyền bị chặn không biến thành benign.

Kiểm chứng: 3 test collector v4, 15 test verified collection và 10 test security remediation qua. Bao gồm replay từ chối response bị thay report ID dù VIN đúng và hash bằng chứng đã cập nhật. Đọc lại 4 response report đã lưu từ lab: object ID đúng được nhận, thay ID bị loại. Đây là kiểm offline trên bằng chứng lab cũ, chưa chạy campaign/live request mới, chưa kết luận model đạt đề cương.

Runner mới: `bash scripts/run_thesis_collection_v4_2.sh`. Manifest `BOLA-VERIFICATION-V4-2-2026-11-17.sha256` đã kiểm thành công; kế thừa manifest v4.1 và chỉ thay hash hai file đã sửa, thêm runner mới. Manifest lịch sử giữ nguyên; runner cũ sẽ từ chối source đã đổi hash. Không tự khởi chạy thu nhiều giờ trong lượt vá này. Dataset và model cũ không được sửa hay tái chứng nhận.
