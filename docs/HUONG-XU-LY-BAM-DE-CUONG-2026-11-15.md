# Hướng xử lý phù hợp với đề cương — nghiên cứu bổ sung 15/11/2026

## Khuyến nghị

Giữ XGBoost, cửa sổ5 phút/bước1 phút, crAPI/BOLA, Envoy+OPA và shadow cảnh báo làm khung chính. Ưu tiên xác minh thông tin có thể quan sát và dữ liệu đối chứng; giữ B gốc làm phép kiểm chuẩn. B theo workflow/thời gian là nhánh mở rộng nhỏ để thử có điều kiện; ngữ cảnh quyền object từ authority là phương án mở rộng mạnh hơn cần thống nhất với GVHD, không tự coi là đúng nguyên văn bộ B ban đầu.

Không có bằng chứng về một cách vừa giữ nguyên toàn bộ thông tin B hiện tại, vừa chắc chắn làm A+B vượt HTTP mạnh. Nguồn dữ liệu, giả thuyết, định nghĩa và tiêu chí cần được phân biệt. Cần có điểm quyết định sau pilot thay vì tìm mô hình vô hạn trên cùng dữ liệu đã xem.

## Các ràng buộc của đề cương gốc

Đọc lại PDF, trang3–7:

- ML kiểm BOLA; BFLA/lateral movement kiểm mặt phẳng chính sách. Không chuyển target ML sang lateral movement để dùng tín hiệu workload thuận lợi hơn.
- Chính: XGBoost, input Envoy/OPA; A có quan hệ user–object. Không bỏ object/history hợp lệ của A vì A quá mạnh.
- B mô tả danh tính đích, cặp mới, PDP từ chối, cross-cloud. Thêm workflow/entitlement phải khai báo khác biệt, không đổi tên B gốc hậu nghiệm.
- Dữ liệu≥100 lượt độc lập và150 giờ nền, split thời gian/buffer, biến thể dành test, đối chứng âm/SHAP.
- A+B đạt recall/FPR/holdout và CI95 chênh PR-AUC dương so A/baseline. Một kết quả âm có giá trị khoa học nhưng chưa tự đáp ứng điều kiện định lượng; mục7 cho phép rà soát sau shadow với GVHD.
- ML phát cảnh báo song song, không tự can thiệp.

## Hai điểm mới cần sửa cách diễn giải

### 1. Static không đồng nghĩa coarse-grained

OPA có thể áp một rule cố định lên dữ liệu ownership/permission thay đổi theo thời gian. Tài liệu External Data dùng chính ví dụ chỉ owner được xóa file, với owner truyền vào input từ hệ thống quản lý tài nguyên. NIST SP800-228 phân biệt quyền gọi dịch vụ và quyền end-user trên resource.

Vì vậy phát biểu nên là: “Cấu hình chính sách service-level hiện tại không bao phủ đầy đủ quyền user–object; nghiên cứu đánh giá phát hiện bổ sung từ hành vi/telemetry trong điều kiện đó.” Không khẳng định OPA hoặc chính sách tĩnh nói chung bất lực trước BOLA. Không dùng thông tin rights đầy đủ rồi vẫn tuyên bố ML là cách duy nhất xử lý.

### 2. A hiện đã dùng một phần lợi ích của lớp định danh

Audit mới read-only một khúc development c0021:

- 37.569 request ID HTTP trong cache đã gán user hiện tại.
- Cả37.569 có trong resolver danh tính từ OPA; BFF audit riêng ghép được2.081 (5,54%). Trên phần giao,2.081/2.081 đồng ý username.
- 420.508 dòng Envoy thô trong khúc không có các field user/username/subject/sub/authorization/cookie/headers được kiểm. Đây là raw log nhiều hop, không phải420.508 request độc lập.

Mã `ab_features.identity_map` đọc cookie/JWT trong OPA rồi parser Envoy dùng trace_user để gom theo user. Vì vậy “A chỉ lấy giá trị từ HTTP” không đồng nghĩa “toàn pipeline A không dựa vào OPA”. Thiết kế trước đã công bố resolver dùng chung; đây là cách giữ cùng entity/population cho ablation, không tự chứng minh có gian lận hay label leakage.

Giới hạn: audit lấy tập request được resolver hiện tại gán user, nên có điều kiện theo chính resolver đó; không đo coverage toàn bộ HTTP, không phải đối chứng triển khai thực sự khi tháo Zero Trust. HTTP gateway thông thường hoàn toàn có thể log user/session/request mapping nếu được cấu hình. Không dùng 5,54% làm kết luận HTTP nói chung không nhận diện được user.

Hệ quả: tách hai câu hỏi:

- H1: sau khi có cùng danh tính và HTTP, các đặc trưng B có tăng khả năng phân biệt BOLA không? Đây là phép thử A/B chính.
- H2: pipeline Zero Trust giúp attribution, phủ log, xác thực nguồn và truy vết tốt hơn bao nhiêu? Đây là đánh giá hệ thống bổ sung; không thay CI PR-AUC của H1.

Bằng chứng/script: `results/proposal-directions-20261115/identity-dependency.json`, `identity_dependency_audit.py`.

## So sánh các hướng

| Hướng | Thực hiện | Phù hợp đề cương | Điều kiện/giới hạn |
|---|---|---|---|
| 1. B gốc + dữ liệu đối chứng + attribution rõ nguồn | A/B có cùng user/population và thời gian quan sát; sửa nền cùng workflow; đo original B | Sát nhất; làm nền chính | Không bảo đảm B có thông tin thêm; cần pilot trước campaign dài |
| 2. B quan hệ theo workflow/thời gian | Cặp workload hiếm/mới có điều kiện endpoint và lịch sử entity, chuyển tiếp theo request ID | Giữ nguồn Envoy/OPA và ý tưởng quan hệ theo thời gian, nhưng mở rộng bộ B cần báo rõ | Có đối chứng HTTP route/object cùng lịch sử/độ trễ; topology không đổi thì có thể không thêm gì |
| 3. Ngữ cảnh quyền object có nguồn đáng tin | user–resource–action, grant/revoke/expiry, policy version, available_at | Hợp tên đề tài và Zero Trust rộng, nhưng thay giả định/nguồn/bộ B; cần GVHD thống nhất nếu làm chính | Complete rights thường cho phép luật giải trực tiếp. So A+same-context và rule baseline; không lấy fixture làm feature |
| 4. Shadow authorization/workflow checking | Bộ kiểm độc lập kiểm quyền/workflow ở ngoài đường đồng bộ | Giữ cảnh báo không chặn và có bằng chứng; đổi trọng tâm từ ML sang consistency checking | Nếu luật là thành phần phát hiện chính, cần sửa đóng góp ML/tiêu chí; không mô tả là ablation B gốc |
| 5. Phân tích giới hạn và giá trị quan sát của Zero Trust | Báo B không cải thiện ở một số lớp BOLA; đo attribution/trace và điều kiện B hữu ích | Có giá trị nghiên cứu; vẫn cần GVHD rà soát điều kiện A+B>A | Không tự gọi một kết quả âm là đã nghiệm thu tiêu chí dương |
| 6. GNN/Transformer/augmentation để tăng điểm | Thay thuật toán hoặc dữ liệu nhân tạo | XGBoost đã là mô hình chính; đổi mô hình cần sửa phạm vi | Không khắc phục đầu vào thiếu quyền; không ưu tiên trước kiểm observability |

## Tài liệu bổ sung và cách áp dụng đúng

- **FlowWatcher, CCS2015**: proxy HTTP dùng chính sách user–data-access và shadow trạng thái ownership/group; cho thấy kiểm quyền ngoài ứng dụng là khả thi khi có đặc tả. Cũng cho thấy ngữ cảnh quyền suy từ HTTP không tự là thông tin riêng của Zero Trust. Không lấy cơ chế chặn inline của nó thay cho yêu cầu shadow của đồ án.
  https://lsds.doc.ic.ac.uk/sites/default/files/ccsfp224-muthukumaran_0.pdf
- **AuthProbe, preprint2026**: dùng nhiều danh tính kiểm soát được, lấy object của từng owner, truy cập chéo và đối chiếu phản hồi owner. Phù hợp để xây ground truth/pilot; đây là scanner, không phải mô hình ML hành vi. Đánh giá của bài là API synthetic, không bảo đảm hiệu quả crAPI thực.
  https://arxiv.org/abs/2607.20574
- **Links2CPN, IJIS2025**: từ OpenAPI sang mô hình workflow, kiểm trace với auth và request/response. Hỗ trợ nhánh consistency/workflow; đòi thêm đặc tả/body context mà Envoy metadata hiện tại không tự có.
  https://link.springer.com/article/10.1007/s10207-024-00970-5
- **BOLAZ, preprint2025**: resource-ID data flow và ranh giới quyền. Hỗ trợ ưu tiên ngữ cảnh resource/workflow, không chứng minh các bộ đếm SPIFFE sẽ tăng PR-AUC.
  https://arxiv.org/abs/2507.02309v2
- **BolaRay, CCS2024**: mô hình quyền từ quan hệ DB/static analysis, có giới hạn đối với SELECT/data disclosure; không thay thế detector read-BOLA đang cần.
  https://leehaofeng.github.io/papers/2024-BolaRay.pdf
- **Cross-Evidence Authorization State Learning, preprint2026**: bằng chứng có nguồn, trạng thái unknown/conflict, expiry/revocation; benchmark synthetic nên chỉ dùng làm định hướng thiết kế chứ không bảo đảm kết quả thực.
  https://arxiv.org/abs/2611.00738
- **NIST SP800-228**: cả service authorization và end-user-to-resource authorization là các tầng riêng cần xét.
  https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-228-upd1.pdf
- **OPA External Data**: quyền owner có thể được đưa vào input từ nguồn tài nguyên, không phải giới hạn cố hữu của rule tĩnh.
  https://www.openpolicyagent.org/docs/external-data

## Lộ trình tôi chọn

1. **Đi hướng1 ngay:** giữ pilot v3 đang xếp hàng; đọc độ phủ/nhãn/B observability, không gọi nó là xác nhận model. Hoàn thành protocol thu dài và mô hình/ngưỡng freeze sau khi pilot chứng minh dữ liệu dùng được.
2. **Bổ sung phép đo attribution riêng:** instrument BFF log chuẩn user/request/method/path/status cho mọi request trong version kế tiếp, hoặc resolver HTTP độc lập tương đương. Dùng cùng cohort cho A/B, không tự loại dương A không gán được user rồi so hai population khác nhau. Việc deploy/log thay đổi phải sau đợt đang khóa.
3. **Thử hướng2 có giới hạn:** giữ original B để so, thêm B_workflow như secondary. Gate phải cho thấy biến thiên B không chỉ là route/HTTP/missingness. Nếu graph không có thông tin riêng, không mở một campaign dài nữa chỉ để thử mô hình khác.
4. **Điểm quyết định với GVHD:** nếu original/temporal B vẫn không bổ sung, trình dữ liệu và đề xuất hướng3 hoặc hướng5. Hướng3 có cơ chế sát BOLA hơn nhưng phải nhận là mở rộng; hướng5 giữ phạm vi nguồn log hơn nhưng cần rà soát tiêu chí định lượng.
5. **Giữ tiêu chí khoa học:** không tự dùng nhãn chủ sở hữu/fixture làm B; không tự chuyển target sang BFLA/lateral; không loại bỏ HTTP mạnh; không tuyên bố positive acceptance từ kết quả đã xem nhiều lần.

## Ranh giới đo lường để tránh đổi mục tiêu

A với object history đã đạt PR-AUC~1 trên selection nhỏ của dữ liệu cũ. Không coi đó là năng lực thật hoàn hảo; việc thiếu cùng-workflow benign đã được xác nhận. Khôi phục object ID cho A base tạo điểm A+B cao hơn A base, nhưng CI vẫn chạm0 và không vượt object-history control. Đây là lý do phải thay thiết kế dữ liệu, không phải bỏ control mạnh.

Một authority biết đầy đủ user–object–action có thể trả quyết định đúng bằng rule. Nếu B lấy chính quyết định đó, thí nghiệm đo giá trị thông tin quyền và hệ thống audit; không tự chứng minh sự cần thiết của ML. Nhánh ML chỉ có đóng góp riêng khi vượt rule/context baselines trên những tình huống kiểm chứng độc lập, với thông tin/độ trễ tương đương.

## Phạm vi phiên nghiên cứu này

Chỉ đọc tài liệu, mã và một khúc lịch sử development; tạo audit/report riêng. Không đọc điểm trên xác nhận mới, không đổi policy/model/traffic, không sửa các manifest đã khóa, không thay hàng chờ pilot v3.
