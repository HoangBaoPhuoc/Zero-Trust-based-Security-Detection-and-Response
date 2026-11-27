# Rà soát hướng nghiên cứu theo đề cương gốc — 14/11/2026

Đã đọc PDF gốc `~/DeCuongChiTiet_KLTN_ZTA.pdf` (10 trang), đối chiếu bản Docs
`1Ts1Rqsz-i69g-JEA-U4LAij2iboZcRnJHG2OGw9Ea5E`. Các mục quyết định là
mục 5–7, trang 5–7 PDF. Đây là rà soát phương pháp, không thay các mô hình,
ngưỡng hoặc tác vụ đã khóa và đang chờ xác nhận.

## 1. Điều đề cương yêu cầu và các diễn giải cần sửa

| Nội dung | Đề cương thực sự quy định | Hệ quả |
|---|---|---|
| Khoảng cách A+B−A | CI bootstrap 95% của ΔPR-AUC không chứa 0 và A+B vượt A/baseline | Không đòi chênh lệch thật lớn; CI phải dương, không phải chỉ điểm số nhỉnh hơn |
| Nhóm A | HTTP thông thường, **có** quan hệ user–object: số object, object chưa từng thuộc tập truy cập | Không thể bỏ object features để làm A yếu; PDF không ấn định đúng 14 cột hoặc buộc dùng lịch sử mở rộng 30 phút/2 giờ |
| Nhóm B | Danh tính đích, cặp gọi mới, tỷ lệ PDP từ chối, hai tín hiệu cross-cloud từ SPIFFE | Cần trích đúng thông tin riêng của Zero Trust, tránh lẫn HTTP error vào tỷ lệ PDP từ chối |
| Phạm vi entity | Người dùng **hoặc** workload; không nêu all/user/same-user | same-user là phép chẩn đoán có ích của repo, không phải tên tiêu chí bắt buộc trong PDF. Không bỏ nó chỉ vì kết quả kém hoặc tự đổi primary scope sau khi xem test |
| Biến thể chưa thấy | BOLA chuẩn crAPI, có biến thể thủ công dành riêng test; recall ≥70% | Không khóa duy nhất slow-drip 30 phút. Có thể thiết kế giữ riêng các biến thể/workflow khác, trước khi thu; vẫn báo các điểm yếu đã thấy |
| FPR | Recall ≥80% tại FPR 1%; shadow đo false positive thực tế | ROC recall@FPR cố định và FPR ở ngưỡng chọn trên validation là hai số khác nhau; phải báo riêng. FPR triển khai 2,08% là vấn đề calibration, không tự chứng minh mô hình không phân biệt được ở FPR 1% |
| Độ cứng tiêu chí | Mục 7 nói tiêu chí sẽ được rà soát sau số đo shadow | Nếu giả thuyết không được ủng hộ, trình bằng chứng và trao đổi GVHD; không tự đổi tiêu chí hoặc tự tuyên bố đạt |

Mục 6 Bước 4 nhấn mạnh vượt baseline; mục 7 bổ sung rõ phải vượt **cả A**.
Không được chỉ viện dẫn Bước 4 để bỏ yêu cầu A+B > A.

## 2. Bằng chứng nhóm B hiện chưa được khai thác tốt

Đo trực tiếp 25 bảng v2, phạm vi user, bỏ attack_idle, warmup ≥1.800 giây,
dương chỉ BOLA: **92.142 cửa sổ**.

| Đặc trưng | Kết quả |
|---|---|
| n_pair_new | 100% bằng 0 |
| n_xcloud_pair_new | 100% bằng 0 |
| n_pair so với n_dst | Bằng nhau ở 100% cửa sổ |

Nguồn số đo:
`results/model-development-20261114/B-feature-audit-evaluation-scope.json`.

Đây là bằng chứng hai đặc trưng không mang biến thiên sau warmup và một cột
trùng thông tin trong bộ dữ liệu hiện tại. Chưa đủ kết luận parser hỏng:
`History.pair_first` đang là lịch sử cặp gọi **toàn hệ thống**, cập nhật cả
traffic bất thường. Với topology cố định, phần lớn cặp đã được gặp từ đầu.

Ngoài ra, `ml/features_v2.py::window_features` hiện:

- Tính A từ danh sách events gồm Envoy, OPA và BFF. Cần kiểm lại cách đếm,
  dedup và timing để phép đo HTTP không vô tình bao gồm số lượng/thời điểm
  decision log mà một baseline HTTP thuần không có.
- Tính deny_count/deny_rate từ cả decision=False **và** code 401/403 ở mọi
  luồng, chia cho tổng events. Đây chưa phải tỷ lệ PDP từ chối thuần túy.

Hướng thử đúng là kiểm provenance của từng cột: A dùng thông tin HTTP/user–
object có thể quan sát được; B dùng decision và danh tính workload. Việc
gán user cần một quy tắc chung, không làm mất danh tính người dùng của A.

## 3. Hướng khác sát câu hỏi nghiên cứu hơn

### Ưu tiên 1 — chốt bộ đặc trưng chính và tách thí nghiệm mở rộng

Chốt một hiện thực hóa A/B phù hợp mục 6 Bước 2, trước dữ liệu xác nhận mới.
Bản lịch sử object context mới là một baseline HTTP mở rộng mạnh, báo ở
thí nghiệm bổ sung. Không gọi 14 cột trong code là danh sách cố định do PDF
quy định; không chọn một tập A yếu bằng cách nhìn chênh lệch test.

Nếu cần đổi protocol đã khóa, tạo phiên bản thí nghiệm khác và báo đầy đủ;
không sửa mô hình/ngưỡng của đợt xác nhận đang xếp hàng rồi giữ tên cũ.

### Ưu tiên 2 — cải thiện B và kiểm tra đường ghép danh tính

- Đếm tỷ lệ deny từ đúng OPA decision, theo request/hop được định nghĩa rõ.
- Đo độ phủ danh tính nguồn–đích ở mỗi cloud; không suy nguồn rỗng thành một
  cặp danh tính hợp lệ hoặc suy cross-cloud chỉ từ hostname/IP.
- Đánh giá hồ sơ quan hệ theo **chính entity** đang xét: cặp/chuỗi gọi mới,
  cặp ít gặp trong lịch sử, chuyển tiếp giữa dịch vụ và ranh giới cloud.
  Đây là các giả thuyết mở rộng cần định nghĩa trước và ablation riêng,
  không tự coi việc đổi global history thành per-user history là đã sửa lỗi.
- Kiểm chứng các tín hiệu có thực sự khác nhau giữa BOLA và nền. Nếu cả
  hai dùng cùng graph, cùng PDP allow thì không bảo đảm B có thêm thông tin.

### Ưu tiên 3 — dữ liệu phản ánh đúng câu hỏi, có đối chứng khó

Đề cương không giới hạn chỉ endpoint vehicle location. Có thể triển khai
BOLA mechanic report hoặc workflow khác của crAPI, cộng lưu lượng hợp lệ
chạm nhiều đối tượng được phép. Giữ cả burst và slow-drip, nhiều tài khoản,
cùng tài khoản/vai trò có cả hành vi hợp lệ và tấn công.

Mục tiêu là tránh một dấu hiệu đếm object giải được toàn bài toán; không
phải tạo traffic chỉ để ưu ái B. Nền/tấn công cần được ghép điều kiện hợp lý
về số request, vai trò và thời gian; báo các lát cắt khó, không bỏ mẫu thất bại.

Repo có prototype `services/bola-detector/attacks/bola_mechanic_report_scan.py`,
nhưng nó gọi cổng 8888 và có marker `X-Attack-Run-Id`. Không dùng nguyên bản:
phải qua BFF/Zero Trust, bỏ marker, xác nhận ownership và gán nhãn offline.

### Ưu tiên 4 — chỉ chốt kết luận sau đối chứng và xác nhận

Đánh giá baseline ngưỡng có ý nghĩa, A, A+B trên cùng split/nhãn; chọn mọi
tham số bằng development, có buffer và CI theo lượt. Giữ all/user/same-user
để giải thích khác biệt, chốt primary scope trước xác nhận. Tăng số lượt
độc lập nếu CI quá rộng; không coi cửa sổ chồng lấn là quan sát độc lập.

Nếu A mạnh thêm khiến B không cải thiện, đó là kết quả cần phân tích chứ
không phải lý do làm A yếu đi. Mục tiêu ban đầu của đề cương là kiểm chứng
giá trị riêng của nhật ký Zero Trust, không tối đa hóa khoảng cách bằng mọi giá.

## 4. Thứ tự đề xuất

1. Kiểm nguồn dữ liệu và các cột B đang chết/trùng; chốt A/B chính.
2. Xây thí nghiệm mới tập trung vào B và độ đa dạng workflow, giữ A đầy đủ.
3. Giữ kết quả object-context như phần mở rộng, không thay thế ablation chính.
4. Xác nhận độc lập; nếu B vẫn không có đóng góp thì đưa số liệu shadow và
   phân tích tới GVHD để rà soát mục tiêu định lượng theo chính mục 7.
