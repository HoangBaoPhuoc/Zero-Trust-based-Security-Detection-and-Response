# Nhánh B_authz: PDP nhận thuộc tính sở hữu object để phát hiện BOLA — 16/11/2026

Quyết định của người dùng: hệ thống phải phát hiện được BOLA và B phải có tác dụng thật. B_CORE gốc
không có thông tin về quyền object (hằng số trên 159/159 cửa sổ), nên thêm một nguồn B **đặt tên riêng**.
Đây là mở rộng so với đề cương; cần GVHD xác nhận trước khi dùng làm kết quả chính.

## Cơ chế
- **BFF (PEP)** đã gắn thuộc tính posture/trust cho OPA. Thêm `x-object-authz: <kind>:<owner|foreign|unknown>`
  cho request đọc object (`vehicle/{uuid}/location`, `mechanic_report?report_id=`).
- **Sổ cấp quyền** (Redis, TTL 24h) chỉ học từ phản hồi 200 thành công, trong phiên của chính chủ, ở lời gọi theo chủ sở hữu:
  danh sách xe của mình, và `contact_mechanic` (id report vừa tạo). Đọc trái phép thành công **không bao giờ** tạo grant.
- `owner` = người gọi giữ grant; `foreign` = người khác giữ grant còn người gọi thì không; `unknown` = chưa có bằng chứng
  (không bao giờ suy ra deny từ việc vắng bằng chứng). Redis lỗi → `unknown`, không chặn request.
- OPA **không enforce** theo thuộc tính này; decision log của OPA ghi lại header → `ml/object_authz_features.py` đọc.
  Chỉ tin hop `bff → backend`; bản sao do client gửi ở hop edge/WAF bị bỏ qua, BFF còn xóa header này khỏi request của client.
- Cột (tách riêng khỏi B_CORE): `oa_n_object, oa_n_owner, oa_n_foreign, oa_n_unknown, oa_foreign_rate, oa_unknown_rate`.
  Nhãn không bao giờ vào file đặc trưng; chỉ dùng để báo độ phủ theo nhãn.

## Vì sao không phải vòng tròn, và giới hạn
- Nhãn lấy từ nguồn gốc request trong ledger của collector; thuộc tính lấy từ sổ runtime của BFF. Hai nguồn độc lập.
- Nếu sổ biết hết quyền thì **luật `oa_n_foreign>0` đã giải bài toán**. Evaluator (`ml/object_authz_experiment.py`)
  luôn báo `rule_oa_foreign` cạnh mô hình và so `A_strong+B_AUTHZ` với luật đó. Nếu bằng nhau, kết luận là giá trị của kiểm soát
  quyền ở PDP, không phải của ML.
- ML chỉ có việc khi bằng chứng không đầy đủ (`unknown` do attacker đoán ID chưa ai sở hữu, sổ mất sau TTL, v.v.) — phải
  báo độ phủ `unknown` theo nhãn (có trong `object-authz-audit.json`).
- crAPI không có chia sẻ/ủy quyền trên các object này; ở hệ có chia sẻ, `foreign` ≠ deny.
- Chưa có dữ liệu thật: BFF mới chưa được triển khai, nên chưa có số recall/FPR nào cho nhánh này.

## Kiểm thử
`tests/test_object_authz.py` (7), `test_object_authz_features.py` (5), `test_object_authz_experiment.py` (4); toàn suite 189 đạt.
Manifest: `docs/B-AUTHZ-2026-11-16.sha256`.

## Việc tiếp theo (cần triển khai live)
1. Build `ztlab/bff:authz-20261116`, import vào node AWS, `kubectl set image` (rollback: `ztlab/bff:repair-20261116-2`).
2. Smoke: own-list → đọc own (`owner`), đọc xe người khác (`foreign`), id lạ (`unknown`); kiểm header trong decision log OPA/Loki.
3. Pilot v4.1 (có ghép callback) → `object_authz_features build` → `object_authz_experiment`.
4. Khóa protocol/recipe trước khi thu confirmation; báo cả nhánh B_CORE gốc.

## TRẠNG THÁI SAU KHI ĐỌC LẠI ĐỀ CƯƠNG (cập nhật 16/11)
Đề cương trang 3 nói PDP tĩnh không có cơ sở biết bản ghi thuộc về ai và đó là lý do cần ML; đưa quan hệ sở hữu vào PDP
trái tiền đề này. **B_authz bị đình chỉ (parked)**: BFF live đã rollback về `ztlab/bff:repair-20261116-2`; phần tích hợp
BFF được lưu thành `docs/B-AUTHZ-BFF-INTEGRATION.patch` (không áp dụng); `services/bff/main.py` khớp image đang chạy.
Chỉ dùng lại nếu GVHD đồng ý đổi tiền đề. Bằng chứng rollout/rollback: `results/b-authz-rollout-20261116/`.
