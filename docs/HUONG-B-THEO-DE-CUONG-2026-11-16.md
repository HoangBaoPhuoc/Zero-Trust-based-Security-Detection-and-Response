# Chọn hướng B bám đề cương — 16/11/2026

Nguồn tiêu chí: `DeCuongChiTiet_KLTN_ZTA.pdf` trang 5–7. Đây là quyết định thiết kế dựa trên bằng chứng
hiện có; **không phải kết quả A+B > A**.

## Các điều khoản đề cương ràng buộc hướng B

| Điều khoản | Hệ quả |
|---|---|
| BOLA = "dùng tài khoản hợp lệ, gọi đúng chức năng được phép, chỉ thay mã định danh" | PDP cấp hàm cho phép request này; B (đồ thị gọi) giống request lành tính |
| "BFLA và lateral movement là phép thử cho mặt phẳng chính sách, không phải mục tiêu cuối của ML" | Tín hiệu workload/PDP-deny được thiết kế cho lớp tấn công đó, không phải BOLA |
| B = số danh tính đích, cặp gọi mới, tỷ lệ PDP từ chối, cross-cloud (trang 6) | Không đổi định nghĩa cột; mọi mở rộng phải đặt tên và baseline riêng |
| XGBoost; 3 cấu hình: baseline luật, A, A+B (Bước 4) | Không đổi mô hình để chạy theo điểm |
| "Mô hình phải vượt baseline có ý nghĩa thống kê thì đóng góp mới được xác lập" | Đề cương tự dự liệu trường hợp **không** xác lập được |
| Mục 7: tiêu chí "sẽ được rà soát lại sau khi có kết quả đo ở shadow mode" | Có cơ chế chính thức để điều chỉnh tiêu chí cùng GVHD |

## Bằng chứng hiện có

- B_CORE hằng số trên 159/159 cửa sổ pilot (`results/b-research-20261116/constant-b-audit.json`).
- Development 14/11: A+B_core = A (PR-AUC 0,632 vs 0,632); B_context không có tín hiệu; A mạnh đạt PR-AUC 1,0 và
  mọi cách ghép B đều CI [0;0] (`baocao-ml-dl/SO-SANH-CAC-HUONG-B-2026-11-14.md`). Phần "+0,278" của `ib_*`
  là thông tin lịch sử đối tượng, mất gần hết khi A được tăng cường lên A_strong (+0,012).
- Tra cứu ngoài (16/11): không có nguồn nào cho thấy telemetry mesh/workload giúp phát hiện BOLA. Công trình
  BOLA (FlowWatcher CCS'15, BOLAZ, BolaRay CCS'24, Links2CPN, hướng dẫn thực hành) đều dựa vào ngữ cảnh
  user–object–quyết định phân quyền. Công trình đồ thị gọi vi dịch vụ (arXiv 2605.24283 và các bài cùng
  nhóm) nhắm tới bất thường hiệu năng hoặc lateral movement — đúng phần đề cương loại khỏi mục tiêu ML.

## Đánh giá các hướng theo đề cương

| Hướng | Bám đề cương? | Quyết định |
|---|---|---|
| (a) Giữ B_CORE gốc, A đầy đủ, thêm A_strong + HTTP cùng deadline làm đối chứng, báo kết quả thật | **Có** | **Làm** |
| Thu thêm giờ cùng workflow / đổi GNN, Transformer | Không (đổi mô hình; không thêm thông tin) | Không làm |
| (b) PDP kiểm sở hữu object, ghi nhận không chặn, đưa deny vào B | Không nguyên văn: đổi nguồn B và biến BOLA thành bài toán mặt phẳng chính sách, luật `owner==user` thay ML | Chỉ làm như nhánh mở rộng **sau khi GVHD đồng ý**, đặt tên riêng, có baseline rule-only |
| (c) PDP chặn BOLA | Không: trái tiền đề "BOLA là hành vi hợp lệ về hàm" | Không làm |

## Kế hoạch bám đề cương

1. Primary: baseline luật ngưỡng, A (HTTP + user–object đầy đủ), A+B_CORE; XGBoost; cửa sổ 300 s/bước 60 s;
   temporal split có buffer; đối chứng A_strong và HTTP cùng deadline. Khóa recipe trước khi thu (`confirmation_plan`),
   chạy bằng `confirmation_executor`, không tối ưu dừng.
2. Thu thập: ≥100 lượt BOLA độc lập, ≥150 giờ nền qua QA, nền gồm các kịch bản khác thường xác định trước
   (N1/N2 sẵn có) cùng actor/workflow. Collector v4.1 (đã có ghép callback).
3. Công bố đúng kết quả. Nếu CI ΔPR-AUC chứa 0 thì "đóng góp của B chưa được xác lập" theo Bước 4; vẫn báo
   recall tại FPR 1%, holdout, đối chứng âm, SHAP.
4. Giá trị của Zero Trust vẫn chứng minh được ở các tiêu chí không phụ thuộc A+B>A: mTLS/SPIFFE + PDP chặn
   BFLA, lateral, posture; attribution/truy vết (H2); overhead; shadow có evidence. Báo riêng, không gộp vào H1.
5. **Trước khi thu confirmation**, họp GVHD theo Mục 7 để chốt hai việc, ghi biên bản và khóa trước dữ liệu:
   - nếu B_CORE vẫn không có thông tin bổ sung sau A_strong ở development, tiêu chí A+B>A được hiểu là giả thuyết
     có thể bị bác bỏ (kết quả âm được chấp nhận) hay cần sửa;
   - có cho phép nhánh mở rộng (b) như một cấu hình tên riêng, kèm rule-only baseline, hay không.

## Việc đã/chưa làm
Đã: A04 (ghép callback), A07 (executor + acceptance), tài liệu này. Chưa: adapter live cho executor, ghi
`scenario_mix` ở chunk nền, pilot v4.1, nhánh (b) (chờ GVHD).
