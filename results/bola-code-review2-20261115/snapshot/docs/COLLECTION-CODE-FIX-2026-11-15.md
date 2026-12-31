# Sửa code thu dữ liệu và feature — 15/11/2026

Đường chạy mới: `bash scripts/run_bola_collection.sh`. Runner dùng pilot v3
đã khóa, chờ đợt confirmation cũ thu đủ 8 chunk, rồi mới phát traffic.
Không tự chạy chiến dịch dài, train model hay deploy sau pilot.

- `ml/feature_contract.py`: A chỉ dùng HTTP canonical; B dùng OPA canonical
  theo request/policy hop. HTTP 401/403 không tự thành PDP deny. Thiếu quyết định
  hoặc cloud giữ unknown; quyết định mâu thuẫn trong cùng hop làm dừng xử lý.
- Object parser đếm UUID, ID số, ID opaque và query ID, gồm public post.
  Parser lịch sử và cửa sổ phải thống nhất; không lọc object theo AUC quan sát.
- `tests/collection_quality.py`: yêu cầu cả own/foreign cho từng actor/workflow,
  cặp có cùng tốc độ, số request/object và mức quen thuộc; request phải thành công,
  có object, request ID và hash response. Thiếu benign location không thể chỉ
  nhờ HTTP 200 mà qua gate.
- `ml/features.py`: kiểm tra ledger/plan trước extraction, kiểm tra trace từng
  episode, ghi schema `http-opa-separated-v1`, chất lượng và hash nguồn.
- Giữ nguyên file legacy/freeze để tái lập benchmark cũ. Pipeline mới không
  hot-swap feature vào model cũ; cần train/freeze và xác nhận độc lập mới.

Kiểm chứng: 16 test mới, gồm phản ví dụ nhiễm nguồn, đếm trùng, thiếu đối chứng,
unknown, object parser và dựng dataset end-to-end từ fixture 96 request.
Tổng 51 test mới và hồi quy pilot v2/v3, A/B đều qua trong `ml-venv`.

Bản sửa loại các lỗi đã chứng minh và giảm shortcut của thiết kế thu thập.
Nó không bảo đảm A+B hơn A: B cần có tín hiệu tăng thêm so với A mạnh, đánh giá
trên dữ liệu độc lập và CI theo lượt. Pilot không đáp ứng thay cho toàn bộ
100 lượt tấn công/150 giờ nền hay các tiêu chí nghiệm thu đề cương.
