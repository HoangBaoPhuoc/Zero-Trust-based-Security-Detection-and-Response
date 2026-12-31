# Nghiên cứu sâu: B có thể giúp phát hiện BOLA ở đâu?

Ngày rà soát: 15/11/2026. Phạm vi: đề cương PDF trang 5–7; source policy,
collector và feature của repo; công trình gốc dưới đây. Đây là phân tích thiết
kế, không phải kết quả model mới. Không sửa freeze hay traffic đang chạy.

## Nhận định chính

Hướng tách nguồn A/B và thu đối chứng own/foreign là phù hợp để kiểm tra giả
thuyết của đề cương. Tuy nhiên, sửa parser chỉ khôi phục phép đo đúng; nó không
bổ sung thông tin quyền-object mà log chưa có. Với policy và workflow hiện tại,
B workload/PDP/cross-cloud có nguy cơ chủ yếu phản ánh endpoint/topology, vốn
HTTP A cũng có thể dự báo. Đây là giả thuyết cơ chế cần đo, chưa phải kết luận
B vô ích hoặc đề cương sai.

Cần sửa một diễn giải trước đây: phân bố B giống nhau giữa hai nhãn không đủ
bác bỏ giá trị tăng thêm của B khi ghép A. Cần kiểm tra tương tác A–B và so sánh
model trên dữ liệu độc lập, thay vì quyết định chỉ từ feature importance hoặc
phân bố B riêng lẻ.

## 1. Tài liệu gốc thực sự hỗ trợ điều gì?

| Nguồn | Kết quả liên quan | Giới hạn khi áp dụng vào repo |
|---|---|---|
| [OWASP crAPI challenges](https://github.com/OWASP/crAPI/blob/develop/docs/challenges.md) | Challenge xe và mechanic report là bài toán truy cập dữ liệu người khác | Phải xác nhận đúng version, đường đi policy và response đang triển khai |
| [SPIFFE/SPIRE comparisons](https://spiffe.io/docs/latest/spire-about/comparisons/) | Workload identity phục vụ xác thực; policy ủy quyền là lớp riêng | SPIFFE ID không tự chứa quyền của end user trên từng xe |
| [FlowWatcher, CCS 2015](https://lsds.doc.ic.ac.uk/sites/default/files/ccsfp224-muthukumaran_0.pdf) | HTTP proxy theo dõi trạng thái quyền qua UDA policy, user/group/object và request–response | Cần mô tả policy và theo dõi thay đổi; thiếu coverage có thể bỏ sót |
| [BolaRay, CCS 2024](https://leehaofeng.github.io/papers/2024-BolaRay.pdf) | Suy luận mô hình quyền bằng SQL và static analysis | Bản công bố hỗ trợ PHP; không coi SELECT là thao tác nhạy cảm nên không trực tiếp giải quyết rò rỉ vị trí xe qua GET |
| [BOLAZ, arXiv v2, 2025](https://arxiv.org/html/2507.02309v2) | Theo luồng sinh/tiêu thụ resource ID, suy ra phạm vi quyền và kiểm runtime | Cần phân tích source/frontend, có giả định về lưu trữ và truyền ID; là preprint, không phải ablation XGBoost A/B |
| [Links2CPN, IJIS 2025](https://link.springer.com/article/10.1007/s10207-024-00970-5) | OpenAPI thành CPN; kiểm sự phù hợp của luồng request–response | Cần đặc tả quan hệ operation và log giàu nội dung; không phải chỉ access log hiện tại |
| [Cross-Evidence, arXiv 2611.00738](https://arxiv.org/html/2611.00738v1) | Mô hình quan hệ quyền, nguồn bằng chứng, hiệu lực thời gian và quarantine | Tác giả ghi rõ benchmark tổng hợp; chưa chứng minh tổng quát hóa trên ứng dụng độc lập |
| [MOCGuard, IEEE S&P 2025](https://lfysec.github.io/paper/mocguard-oakland25.pdf) | Phân tích Java/SQL và quan hệ dữ liệu để tìm thiếu owner check | Là phân tích lỗ hổng; meta-review lưu ý nonowner có thể có quyền hợp lệ |

Suy luận của tui từ các công trình: thành phần gần ngữ nghĩa BOLA là quan hệ
subject–object–action–permission và workflow tạo quyền. Đếm workload/cross-cloud
có thể có ích nếu nó quan sát thêm cơ chế liên quan, nhưng không được xem là
thay thế mặc định cho quan hệ quyền.

Không lấy accuracy từ các bài trên để dự đoán PR-AUC của đề tài: bài toán,
nguồn quan sát, nhãn và đơn vị đánh giá khác nhau.

## 2. Đối chiếu cơ chế với source policy hiện tại

`policy/service-graph-crapi.yaml` và `opa/crapi-policies/service_acl.rego` cho:

```
aws/bff -> openstack/crapi-identity
GET /identity/api...
```

Cả `/identity/api/v2/vehicle/{own_uuid}/location` và đường dẫn thay bằng
`foreign_uuid` đều khớp prefix đó. `zta_crapi.rego` có JWT/role/posture/step-up
và ACL workload; `crosscloud_crapi.rego` kiểm principal/ACL/posture. Qua đọc
source, các điều kiện này không tra quan hệ UUID xe với chủ sở hữu của request.
Đây không phải assertion policy live đang giống tuyệt đối source: cần snapshot
cấu hình/image/policy thực tế và trace của pilot trước khi khẳng định runtime.

Nếu hai request có cùng điều kiện đầu vào của các gate trên, có thể nhận cùng
allow, cùng cặp workload và cùng cross-cloud. B khi đó mô tả an toàn của đường
đi nhưng không biểu diễn trực tiếp quyền trên xe. Cho thêm mẫu giống hệt không
tự tạo thông tin còn thiếu. Ngược lại, nếu B có biến thiên do routing, deny hoặc
chuỗi gọi, vẫn phải kiểm biến thiên ấy vượt HTTP route/history hay chỉ dư thừa.

Không đổi policy giữa các nhãn để tạo tín hiệu B; không thêm lateral/BFLA làm
positive ML vì đề cương tách chúng thành phép thử policy.

## 3. Giới hạn gate B và phản ví dụ đã chạy

`ml/b_observability_gate.py` chỉ so sánh phân bố B theo episode. Tên trạng thái
`NO_PAIRED_B_SEPARATION_OBSERVED` diễn tả đúng điều nó quan sát; phần limits cũng
không tuyên bố độc lập toàn cục. Nhưng docstring nói khác biệt B là điều kiện
cần, và hướng dẫn chỉ từ trạng thái này có thể bị diễn giải quá mạnh.

Phản ví dụ tổng hợp, mỗi hàng có xác suất bằng nhau:

| A | B | Nhãn |
|---:|---:|---|
| 0 | 0 | benign |
| 1 | 1 | benign |
| 0 | 1 | attack |
| 1 | 0 | attack |

Mỗi lớp có cùng phân bố A và cùng phân bố B; song quy tắc `A != B` xác định đúng
nhãn. B riêng lẻ không giúp; B ghép A giúp hoàn toàn. Đây là chứng minh giới hạn
logic, không phải kết quả trên crAPI.

Đã chạy `results/deep-research-20261115/check_reasoning.py` trên chính hàm audit
hiện tại. Gate báo không thấy phân tách B theo cặp, trong khi entropy nhãn có
điều kiện giảm từ 1 bit khi biết A xuống 0 bit khi biết A,B. Kết quả nằm trong
`reasoning-checks.json` cùng hash source. Không sửa file gate đã khóa.

Do đó: gate dùng để kiểm coverage/biến thiên, không dùng như tiêu chí bác bỏ
B hay cấm thử A+B trên development. Nếu B là hằng số thực sự trên toàn bộ
feature matrix thì khác: nó không phân biệt được mẫu trong matrix đó. Điều này
vẫn không chứng minh mọi workload/phân phối tương lai đều như vậy.

## 4. Bốn khái niệm không được nhập làm một

| Quan sát | Có nghĩa gì? | Không suy ra được gì? |
|---|---|---|
| HTTP 200 | Server đã trả thành công ở giao thức | Truy cập đã đúng quyền |
| OPA allow | Những điều kiện trong policy hiện tại đã qua | Object ownership đã được kiểm nếu policy không có điều kiện ấy |
| User từng thấy/từng đọc ID | Object quen thuộc với lịch sử quan sát | User được cấp quyền; một lần đọc trái phép không tự tạo grant |
| Workload có SVID hợp lệ | Có bằng chứng danh tính workload | End user được phép đọc mọi object phía sau workload |

ID lộ trong public post cũng không tự thành quyền đọc vị trí xe. Trong thiết
kế hiện tại, `seen_direct` chỉ phục vụ matching familiarity; không được tái dùng
thành bảng quyền. Attack lặp lại trên object đã quen vẫn là attack nếu quyền
không đổi. Khi áp dụng cho ứng dụng có chia sẻ/delegation, nonowner không đủ
để gán attack; cần biết quyền theo action, thời gian và tenant.

## 5. Pilot hiện tại trả lời được và chưa trả lời được

Pilot v3 có 24 episode, 12 BOLA, 4 actor, một workflow. Nó phù hợp để kiểm xem
đường thu có giữ được hai lớp cùng actor/endpoint và kiểm đủ trace hay không.
Nó không phải bằng chứng đủ cho đóng góp ML, coverage toàn crAPI hay đủ power.

- Washout giúp tách episode nhưng tạo traffic thưa, ít nền trong cửa sổ đo.
  Đây là đối chứng cơ chế, chưa đại diện cửa sổ có traffic nền lẫn attack.
- Một xe mỗi actor giới hạn số object/familiarity có thể biến đổi độc lập.
  First-read không thể lặp lại tùy ý; nhiều run dùng lại xe không phải nhiều
  trường hợp quyền độc lập. Đổi object cần thao tác hợp lệ của ứng dụng, không
  chỉ đổi ID trong generator.
- Burst/slow là biến thể tốc độ, chưa thay thế hoàn toàn các biến thể hành vi
  hoặc workflow độc lập. Holdout tag chưa chứng minh tập train không dùng nó.
- Cùng actor/object, history chung và cửa sổ 300s trượt 60s tạo phụ thuộc. Phải
  báo số actor/object/pair/ngày và kiểm độ nhạy bootstrap theo block, không chỉ
  báo hàng chục nghìn cửa sổ như các lần thử độc lập.

Ví dụ Bayes đã tính trong script: giữ recall=80%, FPR=1%, precision là 98,77%
khi tỷ lệ positive 50%, 44,69% khi positive 1%, và 7,41% khi positive 0,1%.
Đây là phép tính minh họa, không phải base rate hay precision đo ở lab. PR
phụ thuộc tỷ lệ lớp; cần báo metrics trên nền đại diện và cảnh báo/giờ, không
ngoại suy AP từ bộ đối chứng cân bằng. [Saito & Rehmsmeier, PLOS ONE 2015](https://journals.plos.org/plosone/article?id=10.1371/journal.pone.0118432)

Với 0 lỗi trong 299 negative độc lập, cận trên một phía 95% theo mô hình nhị
thức mới khoảng 0,997%. Các cửa sổ chồng nhau không thỏa độc lập đó. Vì vậy
pilot nhỏ không đủ chứng minh FPR vận hành <=1%, kể cả chưa thấy false positive.

## 6. Cách kiểm đóng góp B phù hợp hơn

Khái niệm cần kiểm là B có giúp dự đoán nhãn khi đã có A hay không. Ước lượng
conditional mutual information trực tiếp từ ít mẫu nhiều chiều dễ sai, nên
không lấy một con số MI trên pilot làm tiêu chí nghiệm thu.

1. Giữ A_base đúng đề cương; thêm A_strong gồm route/method và object/history
   có thể quan sát qua HTTP. Report cả A_base vs A_base+B_core và A_strong vs
   A_strong+B_core. Comparator mạnh là phép kiểm robustness bổ sung.
2. Dùng cùng cohort, window, deadline quan sát, split và budget tìm tham số
   đã định trước. Cho model A+B học tương tác; không kết luận từ B univariate.
3. Chọn ngưỡng trên calibration negatives; khóa trước confirmation. Báo cả
   recall@FPR theo đường ROC và recall/FPR thực tế tại ngưỡng đã khóa.
4. Giữ matched pair cùng partition; split theo thời gian; loại window overlap
   qua biên, kiểm dữ liệu lịch sử không dùng tương lai. Buffer 2h+5m hiện có là
   lựa chọn bảo thủ của protocol; không đồng nghĩa xóa mọi phụ thuộc, vì first
   seen tồn tại lâu hơn 2h. Lịch sử quá khứ hợp lệ không tự là leakage.
5. CI paired theo pair/time-block, báo số block và kiểm độ nhạy trước phụ thuộc
   actor/object. 100 episode là mục tiêu đề cương, không tự bảo đảm power cho
   mọi mức gain; ước lượng power trên development trước khi khóa campaign.
6. SHAP để giải thích model, không tự chứng minh thông tin độc lập hay quan hệ
   nhân quả. Dùng missingness-only và shuffled-label controls; conditional B
   permutation chỉ dùng khi có thiết kế nhóm hoán đổi hợp lệ, không xáo tùy ý
   các cột phụ thuộc rồi coi là kiểm định chính xác.

Các khuyến nghị chống bias theo thời gian/tỷ lệ lớp có cơ sở từ
[TESSERACT, USENIX Security 2019](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury)
và [Arp et al., USENIX Security 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp).
Phân biệt permutation thường với conditional permutation khi feature tương quan
được phân tích trong [Chamma et al., NeurIPS 2023](https://proceedings.neurips.cc/paper_files/paper/2023/hash/d60e14c19cd6e0fc38556ad29ac8fbc9-Abstract-Conference.html).

Kết quả lịch sử trong `results/http-object-fix-v3-20261115/report.md` cho thấy
A_object_history đạt AP gần 1 trên selection nhỏ, B không tăng AP. Nó cho thấy
cần comparator HTTP mạnh; không chứng minh B vô ích, model tổng quát tốt hay
sửa parser mới đã được kiểm chứng. Bộ cũ vẫn thiếu benign location cho actor
pool và chỉ có ít run positive ở selection.

## 7. Hướng xử lý tui đề xuất

Tiếp tục pilot đã sửa như kiểm tra cơ chế; không coi gate phân bố B là phán
quyết về đóng góp. Trước campaign dài, cần một development experiment A/B có
A_strong, tương tác và đối chứng như trên. Không tiếp tục thu hàng trăm giờ
chỉ dựa trên hy vọng đổi model sẽ tạo ra thông tin B.

Nếu có gain vượt A_strong và vượt kiểm tra shortcut: khóa full campaign với
nền đa dạng, các benign khó, first/known object ở cả hai lớp, held-out variant
và đủ độc lập. Không tạo deny/cross-cloud chỉ cho attack để ép gain.

Nếu B gốc yếu: báo trung thực negative result của giả thuyết này, đồng thời
đánh giá hướng authorization-aware như một mở rộng riêng. Cần nguồn quyền
độc lập có thẩm quyền, lifecycle grant/revoke, tenant/action/policy version và
thời điểm available; thiếu dữ liệu phải UNKNOWN. Không lấy fixture/nhãn/owner
của generator làm feature runtime.

Bằng chứng quyền dùng để cấp phép cho một thao tác phải tồn tại hợp lệ trước
thao tác ấy; successful response hiện tại không được tự xác nhận quyền cho
chính nó. Với detector sau giao dịch, response hiện tại có thể là quan sát hợp
lệ theo deadline, nhưng cần nguồn quyền đối chiếu độc lập và comparator A có
cùng nội dung HTTP. Chọn thời điểm quan sát công bằng là điều thiết kế phải
nêu rõ; không đồng nhất detection với enforcement trước request.

Nếu đã có quyền đầy đủ, baseline policy/rule-only là bắt buộc. Không đổi tên
ownership violation thành “B Zero Trust” rồi coi đó là chứng minh nhóm B gốc.
Muốn lấy hướng mở rộng làm đóng góp chính cần trình bày rõ thay đổi so với đề
cương và thống nhất với giảng viên, thay vì tuyên bố đã bám nguyên bản.

## 8. Trạng thái thực tế khi nghiên cứu

Manifest `COLLECTION-REVIEW-2026-11-15.sha256` vẫn xác thực đủ. Pilot reviewed
đang WAITING sau benchmark cũ; chưa có traffic mới và chưa có model train theo
schema mới. Không sửa source đã khóa trong lượt nghiên cứu này. Hai artifact
mới là báo cáo này và phép kiểm reasoning tổng hợp; không gộp thành kết quả ML.
