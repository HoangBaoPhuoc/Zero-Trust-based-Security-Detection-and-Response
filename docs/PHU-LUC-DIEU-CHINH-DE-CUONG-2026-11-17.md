# Phụ lục điều chỉnh đề cương — bản nháp v2, 17/11/2026

Đề tài: Phát hiện tấn công vượt quyền bằng học máy dựa trên nhật ký danh tính và ủy quyền của hạ tầng Zero Trust
cho hệ thống microservices trong môi trường hybrid-cloud. GVHD: ThS. Đỗ Thị Phương Uyên.

Trạng thái: **GVHD đã chốt (sinh viên báo ngày 17/11/2026; cần đính kèm biên bản/email xác nhận)**; đã khóa (hash) trước khi thu dữ liệu xác nhận, xem `PREREGISTRATION-B-AUTHZ-2026-11-17.sha256`. Thay bản v1 (hướng B_PLUS).
**Mục 1–5 của đề cương giữ nguyên.** Chỉ sửa từ Mục 6 trở đi, mức thay đổi ước lượng khoảng 25% (theo số mục phải sửa).

## 1. Vì sao điều chỉnh (bằng chứng development, thăm dò — holdout đã được xem)
1. B nguyên bản (7 cột B_CORE) không phân biệt được BOLA: BOLA hợp lệ ở mức hàm nên cặp bên gọi/được gọi và quyết định PDP không đổi.
   Trên cohort pilot cả 7 cột là hằng số (159/159 cửa sổ); cách tính B_CORE được kiểm lại độc lập, 0 lệch.
2. Mở rộng B theo quan hệ workload × tài nguyên (`ib_*`) vượt A của đề cương nhưng không vượt A có lịch sử object HTTP (A_strong): thêm `ib_*`
   vào A_strong cho ΔPR-AUC CI âm ở cả 3 mốc khi chỉ xét cửa sổ có object. Ba trong năm cột `ib_*` là hằng số hoặc bản sao của lịch sử HTTP (R² 0,97–0,99).
3. Gom A theo session (thay vì người dùng) không làm A yếu đi và B không có ưu thế (ΔPR-AUC tối đa khoảng +0,05).
4. Thông tin mà log HTTP không có là **trạng thái cấp quyền** (người dùng được cấp quyền trên object nào), vì nó nằm trong response.
   Lớp gateway nhận biết danh tính (BFF) thấy được nó và gắn vào danh tính đã xác thực.

## 2. Nội dung sửa (chỉ từ Mục 6)
| # | Vị trí | Sửa |
|---|---|---|
| 1 | Bước 1 | Thêm một dòng: BFF ghi nhận bằng chứng cấp quyền (grant học từ phản hồi thành công của chính chủ) và gắn thuộc tính `owner/foreign/unknown` vào request ở hop `bff→backend`; OPA chỉ ghi vào decision log, **không enforce**. |
| 2 | Bước 2 (nhóm B) | Giữ B_CORE (7 cột). Thêm nhóm B_AUTHZ (6 cột `oa_*`) lấy từ decision log OPA. Nhóm A: nêu rõ chỉ dùng trường từ access log Envoy; đặc trưng "chưa từng thấy" tính nhân quả. |
| 3 | Bước 3 | Nêu rõ tập test có biến thể slow-drip chưa thấy (holdout); nhãn lấy từ ledger của collector, độc lập với sổ grant của BFF. |
| 4 | Bước 4 | Cấu hình: baseline luật ngưỡng, luật `oa_foreign_rate`, A, A+B_CORE, A+B_AUTHZ; đối chứng A_strong. Báo kết quả theo trạng thái bằng chứng và với bằng chứng mỏng đi (mô phỏng, ghi rõ). |
| 5 | Mục 7 (dòng "Mô hình") | Giữ recall ≥ 0,80 tại FPR 1%, ≥ 0,70 trên biến thể chưa thấy, CI ΔPR-AUC không chứa 0, đối chứng âm. Thêm: báo (A+B_AUTHZ − luật `oa_foreign_rate`). |

## 3. Cách diễn đạt để khớp Mục 2 của đề cương
Mục 2 nói chính sách **tĩnh** không biết bản ghi thuộc về ai. B_AUTHZ không phải chính sách tĩnh: grant được học động từ những gì chính người dùng
đã nhận trong phản hồi, ghi ở chế độ shadow, không chặn (đúng Mục 5: không tự động can thiệp). Policy mức object (ABAC/ReBAC, OPA với dữ liệu sở hữu)
vẫn là cách chặn BOLA chuẩn; đề tài đánh giá lớp phát hiện bổ sung bằng ML.

## 4. Tiêu chí và quy tắc giới hạn
Xem `PREREGISTRATION-B-AUTHZ-2026-11-17.md` (định nghĩa cột, cấu hình báo cáo, H1, quy tắc giới hạn khẳng định). Điểm cốt lõi: luôn báo luật `oa_foreign_rate`
cạnh mô hình; nếu mô hình không hơn luật thì kết luận là giá trị nằm ở bằng chứng cấp quyền của lớp Zero Trust.

## 5. Hạn chế (nêu trong báo cáo)
1. Nếu bằng chứng cấp quyền đầy đủ, một luật đơn giản có thể đủ; ML có việc khi bằng chứng thiếu hoặc nhiễu (`unknown`, TTL hết hạn, ID đoán). Các mức bằng chứng mỏng đi là mô phỏng.
2. crAPI không có chia sẻ/ủy quyền trên các object này; `foreign` ≈ trái quyền, không suy rộng sang hệ có chia sẻ. B_AUTHZ chỉ phủ request đọc object;
   tấn công tạo report cho VIN người khác (POST `contact_mechanic`) nằm ngoài phạm vi.
3. Dữ liệu từ lab crAPI, fixture owner-only; chưa có số đo vận hành (FPR thực tế dài hạn).
4. A dùng bảng request-id → người dùng dựng từ log OPA chỉ để gán danh tính cho dòng Envoy; không có cột OPA nào trong A.
5. B_CORE nguyên bản không đạt (kết quả âm), báo cáo đúng như đo được.

## 6. Câu hỏi dự kiến và cách trả lời
| Câu hỏi | Trả lời |
|---|---|
| Đề cương nói PDP không biết sở hữu, sao đưa sở hữu vào? | Không đưa vào PDP. Đó là ngữ cảnh học động từ response, ghi ở chế độ shadow; luật dựa trên nó chỉ là baseline để mô hình phải vượt. |
| Luật `oa_foreign` đã đủ thì cần ML làm gì? | Nếu luật đủ thì kết luận là giá trị của bằng chứng cấp quyền; ML chỉ được khẳng định ở trạng thái `unknown` và khi bằng chứng mỏng đi, với số đo kèm. |
| Sao không viết policy kiểm sở hữu trong OPA? | Cần bảng sở hữu luôn đầy đủ và đồng bộ; thực tế thường thiếu hoặc sai. Đề tài chủ ý chỉ phát hiện, không chặn. |
| Nhãn có lẫn với grant không? | Nhãn từ ledger collector, grant từ sổ BFF; hai nguồn tách biệt, có báo độ phủ thuộc tính theo nhãn. |
| Có áp dụng được thực tế? | Chưa; đây là kiểm chứng khả thi trong môi trường kiểm soát. |

## 7. Việc còn lại trước khi khóa
GVHD xác nhận bằng văn bản; chạy lại live bản sửa warmup (BFLA GET admin và test deny/chaos đã sửa, kiểm live 17/11); băm tài liệu và mã.
Mục tiêu nội bộ: hoàn tất 2/12; hạn cứng 15/12.
