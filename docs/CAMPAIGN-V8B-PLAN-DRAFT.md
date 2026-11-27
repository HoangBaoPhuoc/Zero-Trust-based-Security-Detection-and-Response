# Campaign v8b: bản nháp kế hoạch (chưa freeze, chưa chạy, chờ duyệt)

Ngày soạn 21/11/2026. Không đụng vào v8 đang chạy (`results/campaign-v8-20261120T0133Z`, plan đã freeze).

## 1. Vì sao cần v8b

Kiểm tra 21/11 trên c0001 + c0002 (cửa sổ 5 phút theo user, ghép theo `x-request-id`):

| Nhóm | cửa sổ có chạm object | object khác nhau (max) | verdict `foreign` |
|---|---|---|---|
| load | 1717 | 1 | 0 |
| n2_noise | 21 | 1 | 0 |
| n1_hard_benign | 2 | 1 | 0 |
| n3_benign_anomaly | 1 | 1 | 0 |
| ATTACK | 10 | 2 | 10/10 |

Nguyên nhân gốc (đọc từ `tests/campaign_background_v7.py`):
- Mỗi user có đúng 1 xe (`len(self.vehicles) != 1` -> lỗi), nên mọi benign chỉ chạm tối đa 1 object riêng.
- `n3_benign_anomaly` đọc lại cùng 1 xe nhiều lần, `n1` chỉ đọc 1 xe/lần, `n2` chỉ đọc bài public. Không nhóm nào tạo hành vi "nhiều object" giống BOLA.
- Hệ quả: `unique_object_count` không phân biệt (1 vs 2), còn `foreign` tách tuyệt đối nên mọi detector đều gần hoàn hảo mà không chứng minh gì.

Mục tiêu v8b: tạo benign hợp lệ mà các feature user-object-permission của chị (`unique_object_count`, `cross_owner_object_count`, `new_user_owner_pair_count`, ...) cho giá trị TƯƠNG TỰ attack, để detector phải kết hợp nhiều feature mới tách được.

## 2. Các hành vi benign cần thêm (mỗi loại chỉ dùng object của CHÍNH user hoặc public)

| Mã | Hành vi | Vì sao giống BOLA | Chạm object |
|---|---|---|---|
| H1 | User đọc nhiều báo cáo cơ khí (mechanic report) của chính mình liên tiếp (3-8 report/5 phút) | nhiều object_id khác nhau trong 1 cửa sổ | report của chính user |
| H2 | User tạo report mới rồi đọc ngay (object lần đầu thấy) | cặp user-object mới | report mới của mình |
| H3 | User đọc lại một nhóm object của mình theo nhịp chậm (slow-drip hợp lệ, 1 object / 5-10 phút trong 1-2 giờ) | bắt chước nhịp slow-drip | xe + report của mình |
| H4 | Đọc xe, dashboard, report xen kẽ theo thứ tự ngẫu nhiên (burst 5-15 request/phút) | burst hợp lệ | object của mình |
| H5 | (tùy chọn, cần user duyệt) user có 2-3 xe | `unique_object_count` cao hợp lệ | các xe của mình |

Không có hành vi nào đọc object của người khác. Request cross-owner chỉ thuộc về executor tấn công.

H5 đòi thêm xe qua luồng đăng ký xe của crAPI (có xác thực qua email/OTP) và làm đổi trạng thái ứng dụng, nên cần bạn duyệt riêng; H1-H4 chỉ dùng API đã có (report đã có sẵn trong workflow `mechanic_report` của v7).

## 3. Quy mô và lịch

- Chạy SAU khi v8 kết thúc (~26/11 15:50 UTC) để không chồng tải lên cùng cluster và không làm nhiễu khoảng washout giữa các unit tấn công.
- Thời lượng đề xuất: 72 giờ (26/11 -> ~29/11), buffer 2 ngày, hạn 15/12.
- Mục tiêu: >= 2.000 cửa sổ 5 phút có chạm object benign, trong đó >= 300 cửa sổ có >= 3 object khác nhau (H1/H4/H5); >= 100 cửa sổ slow-drip hợp lệ (H3).
- Tấn công BOLA: tái dùng generator của v7/v8 với plan mới, ít nhất 60 unit nữa (burst/slow/interleave) cách nhau theo washout cũ, nhằm cộng với 132 unit của v8 (tổng >= 190).
- 12 user hiện có (victim01..12); không thêm user mới để không đổi bài toán.

## 4. Điều kiện chấp nhận (khai báo trước, kiểm trước khi chấm model)

1. Mỗi hành vi H1-H4 có đủ số request mục tiêu (kiểm bằng bộ đếm trên sổ background).
2. Benign vẫn 100% nhãn benign: không request nào có `object_verdict = foreign`.
3. Tỉ lệ `unknown`: nếu verdict `owner` cho benign < 50%, phải xử lý (BFF chưa học owner), nếu không feature cross_owner vô nghĩa. Quyết định trước khi chạy, không sau khi xem kết quả.
4. Phân phối `unique_object_count` benign phải CHỒNG attack (ít nhất 20% cửa sổ benign có giá trị >= trung vị attack). Nếu không, thiết kế benign thất bại.
5. Chunk hợp lệ: định danh OPA >= 80%, Loki limit 3Gi đã áp dụng, không có outage vượt ngân sách.

## 5. Kế hoạch phân tích (pre-register trước khi chấm)

- Feature của chị: `unique_object_count`, `response_bytes` (báo AUC 0,5 nếu hằng số), `new_user_owner_pair_count` (owner từ verdict PDP), `cross_owner_object_count`, `object_id_sequential_ratio` (chỉ report id số, nếu có).
- Thêm: `foreign_count`, `unknown_count`, số object mới/giờ, độ giãn cách giữa các lần chạm object.
- Detector: Isolation Forest (baseline chị gợi ý), OCSVM, LOF; luật ngưỡng đơn feature làm đối chứng.
- Báo cáo 2 chế độ: (a) CÓ feature `foreign` (PDP verdict), (b) KHÔNG có `foreign` (chỉ lịch sử user-object), vì (a) gần như là nhãn.
- Chia train/test theo thời gian và theo kiểu tấn công chưa thấy; recall tại FPR 1% và 0,1%; báo cả trường hợp không hơn baseline.

## 6. Rủi ro và việc cần duyệt

| Việc | Cần duyệt |
|---|---|
| Soạn code generator H1-H4 (file mới `tests/campaign_background_v8b.py`, không sửa file freeze của v8) | Có thể làm ngay |
| Thêm 2-3 xe mỗi user (H5) | Bạn duyệt riêng, thay đổi trạng thái ứng dụng |
| Chạy trên cluster 26/11 | Bạn chạy hoặc duyệt từng lệnh, tôi không đổi cluster một mình |
| Disk: còn khoảng 9,7 GB, 72 giờ nữa sẽ sát ngưỡng | Cần dọn hoặc chuyển data v8 sau khi thu xong, trước khi chạy |

## 7. Điều chưa biết

- Owner thật của object chỉ có từ phản hồi của chính chủ (BFF học), nên `new_user_owner_pair_count` chỉ là xấp xỉ.
- Lab chỉ có 12 user và một chứng chỉ thiết bị, nên kết quả tốt trong lab không suy ra được cho hệ thống thật.
