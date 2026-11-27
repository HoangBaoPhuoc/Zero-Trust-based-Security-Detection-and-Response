# Làm thế nào để kiểm chứng đóng góp B tốt hơn?

Ngày 16/11/2026. Đã đọc lại nguồn sơ cấp trực tuyến, source cục bộ và kết quả
pilot pair-session. Đây là đề xuất nghiên cứu; chưa thay policy, model hoặc
khởi động traffic mới. Phương án dưới đây chưa được chứng minh cải thiện ML.

## 1. Phát hiện mới: B không chỉ giống phân bố, mà là hằng số

Audit có thể chạy lại:

```bash
~/ml-venv/bin/python results/b-research-20261116/audit_constant_b.py
```

Cohort: run_id thuộc 24 episode trong plan, history >=1.800 giây, nhãn benign
hoặc attack. Có 159 cửa sổ: 80 benign, 79 attack. Cả 7 cột B_CORE có đúng một
vector, không missing:

| Cột | Giá trị |
|---|---:|
| b_n_dst | 3 |
| b_n_pair | 3 |
| b_pair_new_entity | 0 |
| b_pdp_deny_count | 0 |
| b_pdp_deny_rate | 0 |
| b_xcloud_ratio | 1/3 |
| b_xcloud_pair_new_entity | 0 |

Vì B=b0 trên toàn cohort, mọi hàm f(A,B) trên cohort này chỉ là g(A)=f(A,b0):
B không mang thông tin biến thiên theo mẫu. Đây là kết luận mạnh hơn việc hai
nhãn có cùng phân bố B; phản ví dụ tương tác XOR không cứu được một B hằng số.
Điểm số model vẫn có thể khác do tối ưu/ngẫu nhiên, nhưng không thể ghi đó là
thông tin mới của B. Không ngoại suy kết luận này sang dữ liệu tương lai.

B trên toàn bảng có vài giá trị khác ở nền ngoài episode. Đem các cửa sổ nền
đó so với attack rồi tuyên bố B phát hiện quyền-object sẽ làm lẫn workflow với
nhãn. Phải báo rõ cohort và đối chứng cùng workflow.

Artifact: `results/b-research-20261116/constant-b-audit.json`, có hash đầu vào.

## 2. Nghiên cứu gốc chỉ ra gì?

| Nguồn | Kết quả liên quan | Áp dụng có giới hạn |
|---|---|---|
| [OWASP API1:2023](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/) | BOLA liên quan quyền trên object/action cụ thể | Same role/service không xác định quyền trên từng xe |
| [SPIFFE/SPIRE](https://spiffe.io/docs/latest/spire-about/comparisons/) | Authentication workload tách khỏi authorization | SVID xác thực bên gửi, không tự cấp quyền user–object |
| [FlowWatcher, CCS 2015](https://lsds.doc.ic.ac.uk/sites/default/files/ccsfp224-muthukumaran_0.pdf) | Proxy theo dõi trạng thái quyền qua đặc tả user–data access và HTTP | Ngữ cảnh quyền có thể suy từ HTTP giàu nội dung; không được gọi mọi thông tin này là độc quyền Zero Trust |
| [BOLAZ v2, 2025](https://arxiv.org/html/2507.02309v2) | Phân tích luồng object ID từ API cung cấp tới API sử dụng để xác định biên quyền | Có giả định về source/SQL/data flow; không phải plugin sẵn cho repo, không phải bằng chứng XGBoost A+B_core sẽ tốt hơn A. Dùng tư cách preprint arXiv đã kiểm |
| [OPA External Data](https://www.openpolicyagent.org/docs/external-data) | Policy có thể dùng quyền/ownership từ hệ thống có thẩm quyền | Policy tĩnh vẫn kiểm được dữ liệu động; không dùng lập luận mọi luật tĩnh đều thiếu ngữ cảnh |
| [OPA Decision Logs](https://www.openpolicyagent.org/docs/management-decision-logs) | Log có input, result, metadata policy và ID phục vụ audit; có thể gửi theo đợt | Timestamp quyết định không đồng nghĩa thời điểm log đã sẵn cho detector |
| [Arp et al., USENIX 2022](https://www.usenix.org/conference/usenixsecurity22/presentation/arp) | Chỉ ra các bẫy thiết kế và đánh giá ML security | Kiểm shortcut, nguồn thông tin và comparator trước tuyên bố hiệu quả |
| [TESSERACT, USENIX 2019](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury) | Chứng minh thiên lệch thời gian/phân phối có thể làm sai đánh giá malware | Áp dụng nguyên tắc split/base rate; không coi kết quả malware là kết quả BOLA |

Suy luận của báo cáo: nếu muốn nghiên cứu BOLA sâu hơn, cần quan sát quan hệ
user–object–action và nguồn tạo/cấp quyền. Graph/topology có thể vẫn hữu ích,
nhưng phải đo đóng góp sau khi HTTP đã được đối chứng đầy đủ.

## 3. So sánh hướng đi

| Hướng | Giữ sát đề cương | Khả năng giải nút thắt | Khuyến nghị |
|---|---|---|---|
| Thu thêm 150h cùng location, cùng B_CORE | Cao về tên cột | Không tự tạo thông tin thiếu | Chưa ưu tiên |
| Đổi XGBoost sang GNN/Transformer | Thay thiết kế model | B hằng số vẫn hằng số | Chưa ưu tiên |
| Giữ B_CORE, mở rộng nền/workflow tự nhiên và kiểm A_strong | Cao | Kiểm giá trị B trong phạm vi rộng hơn, chưa bảo đảm gain | Làm phép so chuẩn trung thực |
| Thêm ngữ cảnh quyền có thẩm quyền, quan sát shadow | Mở rộng nguồn B; cần ghi riêng | Trực tiếp gần cơ chế BOLA hơn | Pilot khả thi riêng trước |
| Dùng rule quyền khi đã có quyền đầy đủ | Thay trọng tâm ML | Có thể đủ giải bài toán quyền | Baseline bắt buộc; đo chất lượng/chi phí thực tế |

Khuyến nghị: giữ phép kiểm B_CORE theo đề cương; bổ sung một nhánh nghiên cứu
ngữ cảnh quyền riêng. Không gộp hai nhánh rồi trình như B gốc đã cải thiện.
Nếu mục tiêu nghiệm thu đòi B_CORE nhất thiết thắng, cần trao đổi GVHD trước
khi đổi tiêu chí; kết quả âm có giá trị khi thiết kế và giới hạn được chứng minh.

## 4. Thiết kế nhánh ngữ cảnh quyền

Tạo observer chỉ đọc/shadow, tách khỏi generator và tập nhãn. Ghi nhận sự kiện
cấp/tạo/thu hồi quyền từ application authority được xác thực. Tối thiểu cần
subject, object type/ID, action, nguồn phát, policy version, thời điểm có hiệu lực,
thời điểm hết hạn và available_at thực tế. Không tin publisher_principal chỉ
vì chuỗi JSON có dạng SPIFFE: transport và publisher phải được xác thực.

Repo đã có `ml/entitlement_observer.py` và `ml/authorization_evidence_v3.py`:
đó là bộ kiểm logic offline, chưa kết nối producer được xác thực. Không gọi
chúng là tính năng live đã triển khai. Đường đi cụ thể cần xây sau audit source.

Quy tắc quan sát:

- Endpoint own-list hoặc authenticated creation chỉ chứng minh grant dương
  trong phạm vi semantics đã kiểm. Không thấy grant không tự là DENY.
- Chỉ suy DENY khi nguồn quyền đủ cho action/time đó; thiếu, xung đột hoặc quá
  hạn thì UNKNOWN. Thu hồi cần event/tombstone đúng thời gian; TTL đơn lẻ không
  bảo đảm phát hiện thu hồi sớm.
- ID xuất hiện ở public post chỉ chứng minh đã thấy ID; không cấp quyền đọc
  vị trí. Đọc trái phép thành công không được tự tạo grant mới.
- Request hiện tại có thể dùng quyền đã sẵn trước request. Nếu bài toán phát
  hiện sau response/window, cả A và B phải cùng deadline và cùng quyền dùng
  dữ liệu tương ứng; không lấy response tương lai để dự đoán trước request.
- Nhãn đánh giá có bằng chứng độc lập; không nạp owner map/ledger của generator
  làm feature. Mã hóa/hashing ID không sửa được rò rỉ nhãn từ nguồn này.

Tách hai câu hỏi: **ngữ cảnh quyền có giúp không?** và **kênh Zero Trust cung cấp
thông tin/tính xác thực thêm gì?** Nếu quyền đã quan sát được qua HTTP, đưa cùng
ngữ cảnh ấy vào comparator HTTP. Chỉ chứng thực nguồn là đóng góp về độ tin cậy;
muốn đo nó phải có phép thử giả mạo/thiếu bằng chứng riêng, không suy từ PR-AUC.

## 5. Pilot tiếp theo phải trả lời câu hỏi cụ thể

### Kiểm khả thi trước khi tạo workload

1. Kiểm source và runtime đường own-list/location: có producer quyền độc lập,
   semantics đủ và available_at không? Nếu không, ghi thiếu nguồn thay vì tạo
   cột deny từ fixture.
2. Kiểm mechanic report trước: protocol v3 ghi workflow này chưa bật mặc định;
   `services/bff/main.py` và `opa/crapi-policies/zta_crapi.rego` giới hạn theo role.
   Tài liệu [crAPI gốc](https://github.com/OWASP/crAPI/blob/develop/docs/challengeSolutions.md)
   mô tả challenge report, nhưng chưa chứng minh triển khai này cho owner dùng.
   Chỉ dùng khi legitimate owner và quyền report đã kiểm. Không nới policy để
   ép BOLA thành công; request bị chặn phải giữ outcome blocked.
3. Định nghĩa feature khả thi trước và unit/deadline cho từng cột. Chưa chọn
   feature dựa trên điểm test hay khai báo holdout sau khi đã xem kết quả.

### Ma trận development tối thiểu

Cùng actor và cùng route có cả: own object lần đầu, own object đã quen, foreign
object đã lộ công khai, foreign object đã bị đọc trước đó. Hai nhãn đều có tốc
độ chậm/nhanh và budget tương đương. Thêm benign khó đọc nhiều object chỉ khi
ứng dụng thực sự cấp quyền cho nhiều object đó; không sửa nhãn để tạo cân bằng.
Chia sẻ/delegation/thu hồi chỉ thử nếu ứng dụng hỗ trợ và semantics kiểm được.

Giữ cohort actor–object–action, không chỉ actor–endpoint. Có nhiều object thực
sự khác và nhiều block thời gian; lặp xe cũ nhiều lần không thành nhiều trường
hợp quyền độc lập. Một pilot nhỏ kiểm feasibility, chưa kiểm FPR vận hành.

### Comparator và điều kiện tiếp tục

Báo cùng cohort/split/deadline: A_base, A_base+B_CORE, A_strong,
A_strong+B_CORE; nhánh mở rộng báo thêm A_strong+context và rule-only context.
Nếu có input riêng Zero Trust, thêm ablation cùng context qua HTTP khi khả thi.
UNKNOWN/missingness phải được báo theo nhãn/workflow; không đưa QA marker hay
pair/run ID vào model. Giữ rule score ngoài input để tránh tuyên bố gain vòng tròn.

Dùng selection/calibration/test theo thời gian, pair cùng partition, buffer ít
nhất bao phủ cửa sổ và dependency lịch sử theo protocol. Báo CI theo pair/block,
số actor/object/block và độ nhạy phụ thuộc; threshold khóa từ calibration.
Đo recall, FPR, cảnh báo/giờ, coverage/abstention, detection delay và overhead.
Không ngoại suy precision của pilot 50/50 sang nền vận hành hiếm attack.

Chỉ mở campaign chính sau khi producer, collector nền hỗn hợp, history >=2h,
nhãn attack-origin/outcome, cách tính giờ hợp lệ và số lượt độc lập được khóa.
Không yêu cầu pilot phải thắng mới được báo; không gia hạn confirmation để CI
dương. Nếu quyền đầy đủ và rule đã đủ tốt, tập trung nghiên cứu đồng bộ quyền,
UNKNOWN/thu hồi, evidence và overhead thay vì ép ML làm cùng quyết định.

## 6. Việc có thể làm ngay và việc còn chưa biết

Có thể làm ngay: audit read-only nguồn quyền/source/runtime; thiết kế contract
producer và ma trận pilot; giữ B_CORE làm đối chứng; chuẩn bị phương án trao
đổi GVHD. Chưa biết: producer quyền hiện có có đủ thông tin và đáng tin không,
report owner có được phép trên runtime không, context mới có giúp ngoài HTTP
mạnh không. Không có paper nào đã đọc bảo đảm các câu trả lời này cho repo.

Phạm vi lượt này: hoàn tất research và audit hằng số B; không triển khai observer,
không thay source freeze/policy/model, không thu campaign mới.

## Đính chính sau khi đọc lại nhánh GET mechanic report

Nhận định ở phần kiểm khả thi về giới hạn role chưa đủ căn cứ cho GET:
BFF `_rbac_ok` và Rego `role_read_ok` cho role đọc chung đi qua trước/độc lập
nhánh write mechanic. Chưa xác minh live endpoint; không kết luận bị chặn hoặc
đã khả thi chỉ từ prefix. Xem phân tích source và so sánh các hệ thống tại
[SO-SANH-HE-THONG-XU-LY-BOLA-2026-11-16.md](SO-SANH-HE-THONG-XU-LY-BOLA-2026-11-16.md).
