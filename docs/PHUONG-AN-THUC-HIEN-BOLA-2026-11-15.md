# Phương án nên làm tiếp — dựa trên nghiên cứu và hiện trạng repo

Ngày 15/11/2026. Đây là đề xuất kỹ thuật cụ thể, chưa phải protocol đã khóa để
phát traffic và chưa phải kết quả thực nghiệm. Không thay đổi đợt thu đang chạy.

## Quyết định đề xuất

Ưu tiên hoàn thiện thí nghiệm B gốc trên dữ liệu đúng trước. Song song chỉ
thiết kế tính khả thi của nguồn quyền-object; chưa đưa nó thay B chính. Không
ưu tiên đổi sang deep learning, nới policy, bỏ feature A hoặc thu lại 150 giờ
khi pipeline train/đối chứng cho schema mới chưa sẵn sàng.

Mục tiêu khoa học trước mắt: với cùng user attribution, HTTP thông thường,
ngân sách tìm tham số và deadline quan sát, B gốc có tăng khả năng phát hiện
BOLA trên thời gian tương lai không? Đây là kiểm định feature ablation, không
phải phép đo nhân quả về tổng lợi ích triển khai Zero Trust.

[NIST SP 800-228 upd1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-228-upd1.pdf)
phân biệt service authorization với end-user-to-resource authorization và nêu
resource-level checks. [OPA External Data](https://www.openpolicyagent.org/docs/external-data)
cho thấy policy có thể dùng dữ liệu ownership từ hệ quản lý tài nguyên. Hai
nguồn này hỗ trợ hướng bổ sung ngữ cảnh đúng nguồn, không bảo đảm gain ML.

## 1. Chốt đúng đường quan sát và ground truth

Đối chiếu image digest/config/policy thực tế với source trước pilot. Ghi hash,
request ID, source/destination SPIFFE, method/route/object, user chuẩn hóa,
HTTP status, PDP boolean hoặc unknown. Chỉ ghi trường cần dùng; không đưa
cookie/token vào bảng feature. Đo trace coverage ở từng arm và từng episode.

Một đính chính: `services/bff/main.py::_rbac_ok` hiện cho GET/HEAD/OPTIONS qua
trước nhánh `_MECHANIC_PREFIXES`; Rego `role_read_ok` cũng cho các role đọc.
Vì vậy không đủ cơ sở nói GET mechanic_report bị BFF chặn chỉ từ tên endpoint.
Nếu gặp 403 phải tìm response reason và trace tại BFF/OPA/backend thực sự.
Đọc source không chứng minh deployment dùng đúng bản này.

Giữ vehicle_location là workflow đầu. Thử tính khả thi mechanic_report riêng:
owner tạo report bằng luồng hợp lệ, kiểm VIN từ report, rồi đối chứng caller
khác. HTTP lỗi/thiếu quyền endpoint không được đổi thành positive BOLA hoặc
lý do nới policy. Chỉ thêm workflow vào dataset khi cả hai arm đã xác minh.
Thử nghiệm này chỉ sau khi hết chiến dịch đang chạy để không nhiễu benchmark.

Ground truth nằm ở ledger offline và đặc tả quyền đã xác minh; model không nhận
owner, expected label, pair/episode ID hay fixture map. Request thành công không
được đồng nghĩa benign. Các challenge gốc mô tả cả xe và report, nhưng cần
xác minh trên bản đang triển khai. [OWASP crAPI](https://github.com/OWASP/crAPI/blob/develop/docs/challenges.md)

## 2. Thu hai phần dữ liệu với hai mục đích

### Phần đối chứng cơ chế

Dùng pilot reviewed hiện có để nghiệm thu truy vết và parser. Sau đó thiết kế
một development collection riêng, tăng số actor/object đã xác minh trước khi
ước lượng hiệu quả; số lượng chính thức chốt sau kiểm feasibility và power.
Source seed có 15 victim user, nhưng chưa mặc nhiên coi cả 15 đang có xe hợp lệ.

| Tình huống | Nhãn theo quyền đã xác minh | Mục đích |
|---|---|---|
| Đọc xe mình lần đầu | benign | Không để object mới thành shortcut attack |
| Đọc xe mình đã quen | benign | Hành vi bình thường trên object cũ |
| Đọc xe người khác lần đầu | attack nếu trả dữ liệu trái quyền | BOLA mới |
| Đọc lại xe người khác đã từng truy cập trái phép | attack | Không để familiarity bị hiểu thành quyền |
| Đọc nhiều object mình có quyền | benign | Đối chứng số object cao, chỉ làm khi có đủ object hợp lệ |
| Đọc public post của người khác | benign | Nonowner không tự động là attack; báo theo route |

Mỗi benign/attack pair cùng actor, workflow, số request/object, pace và trạng
thái quen thuộc; thứ tự random theo block. Không để request marker, user pool,
loại ID hoặc thời gian riêng lẻ mã hóa nhãn. Không ép route, cloud hay PDP deny
khác nhau theo nhãn. Với một xe/actor, first-read không thể lặp vô hạn; cần
thiết kế phân bổ object thực tế, không sửa cờ familiarity cho đủ bảng.

### Phần gần vận hành

Nền liên tục phải có các chính actor đó thực sự đọc xe mình và workflow đã
kiểm chứng, cùng public reads và benign khó. Không cho thiếu xe rồi skip và
vẫn coi N1 đạt. Trộn attack theo lịch khóa trước vào nền; đừng dùng toàn bộ
washout yên tĩnh như phân phối kiểm thử vận hành.

Bộ đối chứng giúp kiểm cơ chế; bộ gần vận hành mới dùng để đánh giá FPR,
precision, cảnh báo/giờ, PR-AUC và tác động base rate. Không báo AP của hai bộ
như các con số có thể so trực tiếp nếu tỷ lệ lớp khác nhau.

## 3. Bộ so sánh tối thiểu trước khi thu chiến dịch dài

| Cấu hình | Vai trò |
|---|---|
| Luật ngưỡng object count/new/density | Baseline đề cương |
| A_base | HTTP + user–object đúng định nghĩa đã khóa |
| A_base + B_core | So sánh A/B chính bám đề cương |
| A_strong | A_base + method/route và lịch sử object HTTP 30 phút/2 giờ |
| A_strong + B_core | Kiểm B vượt thông tin HTTP mạnh hay chỉ bù A thiếu |
| Luật PDP deny | Đối chứng xem ML chỉ lặp lại quyết định policy không |

A_strong lấy từ cùng cache HTTP, không dùng owner/nhãn. A_base được giữ nguyên
chứ không thay ngầm bằng comparator mới. Cùng XGBoost, cùng split/cohort và
budget tối ưu đã định; tune trên development, không trên confirmation. Model
cần khả năng học tương tác A–B: phân bố B giống nhau không phải gate bác bỏ.

Thêm shuffled-label, coverage/missingness-only và held-out variant checks.
QA không phải model input chính. Nếu khác biệt chỉ do OPA thiếu log ở một lớp,
phải báo đó là artifact quan sát, chưa phải đóng góp của danh tính workload.

Window timestamp và availability deadline là hai khái niệm khác nhau. Cần
xác minh sự kiện đã sẵn sàng ở thời điểm detector chấm điểm; chỉ dịch timestamp
5 giây không chứng minh điều này. So A/B tại cùng deadline, report độ trễ quan
sát thật. Collector/features hiện có chưa tự chứng minh đầy đủ arrival-time
contract của deployment mới.

## 4. Hoàn thiện training/evaluation cho schema mới

`ml/features.py` đã tạo schema `http-opa-separated-v2`, nhưng chưa có đường
train/deploy mặc định hoàn chỉnh cho schema này. Đây là việc code ưu tiên tiếp
sau pilot, trước khi hứa kết quả model mới:

1. Builder A_strong từ events cache cùng parser/causal intervals.
2. Trainer có allowlist feature theo recipe và bắt buộc schema/hash; không
   nhận metadata nhãn/QA. Check target chỉ BOLA; không nhập BFLA/lateral positive.
3. Splitter theo thời gian, giữ pair cùng partition; bỏ window vượt biên và
   buffer theo protocol. History chỉ dùng quá khứ; báo phụ thuộc còn lại.
4. Calibrator fit ngưỡng chỉ trên calibration negatives. Confirmation khóa
   ngưỡng và tham số; held-out variants không dùng chọn model.
5. Report paired CI theo pair/time-block, số actor/object/run/block, robustness
   theo actor/object, PR-AUC, recall tại FPR và metrics tại ngưỡng frozen.
6. Model package mang schema/feature order/parser hashes; scorer mới từ chối
   schema không khớp. Scorer legacy giữ model legacy cho tái lập.

Test cần có: metadata cấm bị chặn, pair qua biên split bị chặn, sự kiện tương lai
không đổi feature, threshold không đọc confirmation labels, hash/schema khác bị
scorer từ chối, cùng fixture chạy batch và shadow cho cùng vector.

Không gọi các việc trên là đã implement trong lượt nghiên cứu này.
Khuyến nghị về lấy mẫu và tách thời gian dựa trên
[Arp et al.](https://www.usenix.org/conference/usenixsecurity22/presentation/arp)
và [TESSERACT](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury).

## 5. Khi nào mới bổ sung ngữ cảnh quyền-object?

Nếu development cho thấy B_core không tăng ổn định so với A_strong, hoặc trace
cho thấy nó chủ yếu là topology/route, cần đánh giá hướng mở rộng có ý nghĩa
ngữ nghĩa. CI rộng là thiếu bằng chứng, không tự chứng minh không có hiệu ứng;
ước lượng power cho mức gain có ý nghĩa trước khi quyết định campaign.

Thiết kế khả thi hơn là một nguồn quyền của ứng dụng, đọc trạng thái thật hoặc
sự kiện tạo/grant/revoke; detector dùng bản sao chỉ đọc và chạy shadow. Mọi
request được xử lý cùng một cơ chế, không đọc fixtures/labels của generator.
Nguồn được xác thực qua kết nối có kiểm danh tính, không tin trường publisher
trong JSON. Quyền có action/scope/version và thời điểm observed/available/expiry.
Có complete policy mới kết luận DENY từ thiếu grant; còn lại UNKNOWN.

`authorization_evidence_v3.py` mới là consumer prototype: chưa có authenticated
producer, chưa đủ để đưa vào dataset chính. Cần nối nguồn và kiểm provenance,
coverage, stale/conflicting evidence trước. Không lấy TTL tùy ý làm bằng chứng
quyền còn hiệu lực, không coi đọc thành công là tự cấp quyền.

[FlowWatcher](https://lsds.doc.ic.ac.uk/sites/default/files/ccsfp224-muthukumaran_0.pdf)
và [BOLAZ](https://arxiv.org/html/2507.02309v2) là cơ sở tham khảo cho trạng thái
quyền/workflow. Chúng không đồng nhất với B_core của đề cương. Đây là mở rộng
cần nêu rõ trong báo cáo và thống nhất phạm vi đóng góp nếu chọn làm hướng chính.

Nếu dùng evidence E, bắt buộc so luật quyền E, A_strong+E và A_strong+B_core+E.
Nếu luật đã giải đúng mọi ca nhờ quyền đầy đủ, kết luận hữu ích là cải thiện
ủy quyền/quan sát, không phải chứng minh ML có đóng góp mới. UNKNOWN cần báo
coverage/abstention riêng; không gán mặc định benign hoặc attack.

## 6. Quy tắc quyết định trước khi thu >=150h mới

| Quan sát development | Bước tiếp theo |
|---|---|
| Trace/ground truth hoặc balance fail | Sửa và khóa phiên bản mới; không dùng dữ liệu fail để train chính |
| B_core có giá trị tăng thêm bền qua A_strong/controls | Khóa full collection/model/threshold/split, xác nhận độc lập |
| Chưa rõ do ít run, CI rộng | Ước lượng power trên development; không kéo dài confirmation tới khi có ý nghĩa |
| Gain biến mất sau HTTP controls | Báo redundancy/shortcut; nghiên cứu extension E riêng |
| Evidence E chỉ giúp vì là oracle fixture | Loại thiết kế đó; xây nguồn runtime độc lập |
| Rule-only E đã đủ | Báo đóng góp policy, không cố tạo lợi thế ML |

Full campaign vẫn nhắm >=100 lượt tấn công độc lập và >=150h nền hợp lệ như đề
cương; không cộng pilot sửa đi sửa lại thành tập confirmation. Số cụ thể và
lịch chạy phải khóa trước theo mức power, không mặc định 100 run luôn đủ.
Tiêu chí recall/FPR/CI và shadow giữ theo đề cương, không hạ sau khi thấy kết quả.

## Thứ tự công việc nên thực hiện

- P0: pilot reviewed đang chờ + snapshot triển khai, kiểm trace/owner/response;
  xác minh tầng chặn mechanic_report thay cho phỏng đoán cũ.
- P1: train/evaluation đúng schema mới với sáu cấu hình nêu trên và các test
  chống leakage; thiết kế development có nền cùng workflow thật.
- P2: phân tích cơ chế B, ước lượng power và khóa campaign độc lập nếu khả thi.
- P3: nguồn quyền-object xác thực và rule-only controls cho extension, nếu cần.

Tui chọn P0 → P1 làm đường chính hiện tại. Đây là cách thu được câu trả lời
đáng tin cho đề cương sớm hơn việc tiếp tục đổi feature theo kết quả cũ.
