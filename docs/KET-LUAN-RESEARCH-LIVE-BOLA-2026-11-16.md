# Hướng khả thi sau research và kiểm hệ thống live — 16/11/2026

## Quyết định đề xuất

**Ưu tiên khôi phục workflow crAPI hợp lệ và thiết kế đối chứng đa workflow,
giữ B_CORE làm primary.** Chưa ưu tiên cài OpenFGA, đổi model hoặc đưa ownership
thành B chính. Hướng này bám đề cương tốt hơn nhưng CHƯA có bằng chứng bảo đảm
A+B vượt A. Nếu giữ nguyên policy, B_CORE và dữ liệu location hiện tại thì
chưa có căn cứ để khởi động campaign chính.

Lượt này kiểm live bằng quyền truy cập sẵn có: metadata hai cluster, policy
ConfigMap khớp source, code trong image workshop đang chạy, schema và aggregate
DB trong transaction READ ONLY; login hai tài khoản lab và gửi 3 request API
kiểm khả thi. Không thay deployment/policy, không ghi DB trực tiếp, không chạy
campaign mới và không đọc test độc lập để chọn cấu hình. Một request POST đã
thử tạo report nhưng bị callback deny; không có report mới được trả về.

## 1. Lỗi cấu hình đã chứng minh bằng traffic thật

Hai tài khoản pilot có xe, nhưng không có report của chính mình. DB toàn hệ
có 5 report mẫu ở 3 owner mặc định, nên không thể dùng chúng như đối chứng own
cho các actor pilot.

Phép thử bằng victim01 qua gateway mTLS/BFF:

| Lời gọi | Kết quả |
|---|---|
| GET own vehicles | 200, có xe |
| GET mechanic discovery | 200, có mechanic |
| POST contact_mechanic trên xe của mình | 403, response báo callback status 403 |

Loki cho thấy ba hop của POST bên ngoài đều OPA allow. Hop bị deny là:

```
source:      spiffe://ztlab.local/aws/crapi-workshop
destination: spiffe://ztlab.local/aws/crapi-workshop
method:      GET
path:        /workshop/api/mechanic/receive_report
OPA result:  false
```

Envoy callback có `response_flags=UAEX`, `response_code=403`. Source trong image
cho thấy merchant thực hiện callback GET này để tạo ServiceRequest. ACL nguồn
`policy/service-graph-crapi.yaml` và ACL generated thiếu cạnh workshop→workshop.
Vậy đây là **luồng nghiệp vụ hợp lệ bị service ACL chặn**, không phải bằng chứng
OPA đã kiểm ownership và chặn BOLA.

Artifact:
`results/research-live-feasibility-20261116/workflow-probe/failure.json`,
`callback-decisions-from-loki.json`, `deployed-source/`, `source-audit.json`,
`db-schema.txt`, `opa-routing.json`.

Đây là vấn đề cần sửa trước khi lấy workflow report vào dữ liệu. Nó KHÔNG giải
thích thay cho mọi kết quả cũ, và không thay đổi kết luận B_CORE hằng số trên
159 cửa sổ location của pilot đã hoàn tất.

## 2. Bản sửa cụ thể đã chuẩn bị và kiểm offline

Candidate source graph chỉ bổ sung:

```
aws/crapi-workshop → aws/crapi-workshop
GET /workshop/api/mechanic/receive_report?<query>
```

Dùng dấu `?` ở cuối prefix để khớp route callback có query và tránh cho qua
`receive_report_extra` trong matcher hiện dùng startswith. Đây là chi tiết phụ
thuộc matcher hiện tại, không phải quy tắc chuẩn cho mọi engine.

- Patch: `results/research-live-feasibility-20261116/callback-service-graph.patch`.
- Graph candidate và Rego candidate được sinh bằng generator có sẵn, đặt riêng
  trong cùng thư mục; chưa ghi lên source graph hoặc policy live.
- Kiểm qua OPA CLI riêng đọc Rego được mount trong pod, override data trong
  truy vấn; không gọi API ghi policy/data của server.
- 6 ca đạt: callback đúng được allow ở candidate; report path khác, POST, path
  suffix giả, source khác và source rỗng vẫn deny. Current policy deny cả 6.
- Đây là kiểm policy semantics; chưa phải kiểm end-to-end sau triển khai,
  chưa chứng minh netpol phù hợp và không chứng minh gain ML.

Sau khi triển khai sửa hợp lệ trong một cấu hình thí nghiệm mới cần re-freeze
policy/image/config và chạy lại preflight, workload hợp lệ và policy regression.
Không đổi policy giữa hai nhãn hoặc sửa chỉ để một attack đi qua. Dataset trước
và sau sửa phải có version/protocol riêng.

## 3. Hai thiếu sót pipeline phải xử lý trước report pilot

**Correlation nội bộ.** Callback có request ID mới, không có correlation ID của
POST cha. Cache chuẩn hóa vẫn gán nó cho victim01 từ thông tin quan sát được,
nhưng không thể gọi hai request là cùng một trace cha–con. Vì vậy B_CORE tổng
hợp theo user/window có thể quan sát callback; per-request graph theo root ID
không tự bao phủ nó. Không nối bằng timestamp gần nhau. Nếu muốn graph cha–con
phải có propagation/span instrumentation được kiểm riêng.

**Replay hiện chỉ hỗ trợ vehicle.** `tests/verified_bola_collector.py::replay`
chặn workflow ngoài vehicle_location. Dù transport cũ có nhánh report, không
thể bật report trong protocol mới rồi coi toàn pipeline verified đã hỗ trợ.
Cần response contract/replay cho report ID, vehicle/VIN, quyền và outcome;
labeler phải xử lý request nội bộ/background chưa có trong ledger, tránh âm
thầm loại toàn bộ cửa sổ report hoặc gán chúng benign.

Nhận định trước đây “GET mechanic_report bị role gate chặn” không đúng với
source đã đọc: BFF/Rego cho GET theo role đọc chung. Lỗi live vừa tái hiện là
callback ACL ở bước tạo report; chưa đọc report của hai actor vì tạo chưa đạt.

## 4. Nguồn quyền có thật nhưng chưa phải input của PDP

Schema/source trong deployment có:

- `vehicle_details.owner_id → user_login.id`.
- `service_request.vehicle_id → vehicle_details.id`.
- `service_request.mechanic_id → mechanic.user_id`.

`GetReportView.get` lấy ServiceRequest theo ID rồi serialize, chưa thấy owner
check ở hàm đó. Một endpoint comment khác kiểm vehicle.owner với user, trong
khi mechanic service-request list lọc assigned mechanic. Cần khai báo quyền
theo action, không coi mọi nonowner đều trái phép và không suy policy toàn
ứng dụng chỉ từ DB owner.

Có thể nghiên cứu object-level OPA bằng nguồn này ở nhánh riêng. Tuy nhiên,
đó là thay nguồn/quyết định so với B hiện tại. Enforce deny có thể lộ qua HTTP
403 của A; shadow deny phải ghi riêng và so với rule-only. Không mô tả quyết
định shadow như PDP thực sự đã từ chối để giữ tên cột B cũ.

## 5. Hệ thống/nghiên cứu khác cho thấy lựa chọn nào đáng tin?

| Hướng đã kiểm nguồn | Giá trị thực tế | Độ phù hợp mục tiêu hiện tại |
|---|---|---|
| [Cloudflare API Shield](https://developers.cloudflare.com/api-shield/security/bola-vulnerability-detection/) | Gắn nhãn rủi ro từ enumeration và parameter pollution; cần kiểm authorization phía ứng dụng | Chủ yếu là tín hiệu HTTP/A. Không dùng làm bằng chứng workload B có gain |
| [Links2CPN, IJIS 2025](https://link.springer.com/article/10.1007/s10207-024-00970-5) | Kiểm conformance từ đặc tả OpenAPI và log request/response giàu nội dung | Có ích để thiết kế workflow, không tương đương B_CORE; chưa chọn thay XGBoost |
| [Cross-Evidence, arXiv 2611.00738](https://arxiv.org/abs/2611.00738) | Học trạng thái quyền, quản lý evidence/quarantine; thử trên benchmark tổng hợp | Báo FPR 33,65% trên benchmark đó, không hỗ trợ kỳ vọng đạt FPR 1% của đồ án; chưa ưu tiên |
| [OPA External Data](https://www.openpolicyagent.org/docs/external-data) | Cho policy dùng metadata quyền từ nguồn có thẩm quyền | Phù hợp nhánh kiểm quyền-object, nhưng phải báo nguồn và baseline mới |
| [Google Zanzibar](https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/) | Quản lý và kiểm quyền-object có tính nhất quán | Kiến trúc tham khảo, chưa cần thêm dependency này vào lab |

Không lấy accuracy/F1 trên benchmark khác làm dự đoán recall/FPR ở crAPI.
Research bổ sung không tìm được bằng chứng trực tiếp rằng chính 7 cột B_CORE
hiện tại sẽ đạt gain BOLA trên thiết kế của repo.

Các thí nghiệm cục bộ ngày 14/11 đã thử graph/workload-object/fusion; cải thiện
so với A yếu hơn có thể được giải thích một phần bằng HTTP route/history và
mốc thời gian. Xem `baocao-ml-dl/SO-SANH-CAC-HUONG-B-2026-11-14.md`. Không quay
lại chọn con số đẹp đó làm lý do nâng nhánh đã thất bại thành primary.

## 6. Phương án được xếp hạng theo đúng đề cương

### Ưu tiên 1: hoàn thiện phép thử B gốc bằng workload thật

1. Sửa callback hợp lệ bằng candidate tối thiểu, kiểm policy regression rồi
   khóa version mới. Hoàn thiện report evidence/replay và contract cho nội bộ.
2. Pilot development hai workflow location/report, mỗi actor có cả own và
   foreign reads, lần đầu và đã quen, chậm và nhanh; quyền ground truth độc
   lập. Không tạo foreign-only workflow hoặc actor/cloud riêng cho attack.
3. Nền hỗn hợp gồm hành vi hợp lệ và benign khó ở cùng actor/workflow, có
   lịch sử đủ >=2h. Không tính thời gian washout là nền hoạt động hợp lệ.
4. Giữ window 300s/step60, XGBoost, nguồn A HTTP và B OPA/SPIFFE tách biệt.
   B_CORE primary, A có user–object đầy đủ; thêm A_strong và matched-deadline
   HTTP làm đối chứng kiểm tính bổ sung.
5. Kiểm B có biến thiên được hiểu và A+B cải thiện loại lỗi nào trên development.
   B hằng số thì chưa có căn cứ train để tìm gain; B có biến thiên vẫn chưa đủ
   khẳng định hữu ích. Công bố cả kết quả không cải thiện.
6. Chỉ sau đó khóa campaign với >=100 lượt độc lập, >=150h nền qua QA,
   temporal split/buffer, calibration và holdout. Kiểm recall>=0,80 tại FPR1%,
   CI95 ΔPR-AUC dương so A/baseline, recall holdout>=0,70 và đối chứng âm.

Cơ chế cần tìm là B giải thích khác biệt ngữ cảnh nội bộ còn lại sau HTTP,
đặc biệt giảm false positives benign khó. Không gắn deny, posture xấu hoặc
lateral movement chỉ vào attack để tạo hiệu ứng.

### Ưu tiên 2: nhánh object-level PDP nếu hướng 1 không có tín hiệu

Có cơ chế gần BOLA hơn nhưng cần chốt semantics quyền, dữ liệu cập nhật,
available_at, policy version và baseline luật. Đây có thể phù hợp kiến trúc
Zero Trust, nhưng chưa tự đáp ứng so sánh ML gốc. Không thay primary B hoặc
ngưỡng sau khi xem confirmation. Mọi thay đổi phạm vi nghiệm thu cần thống
nhất GVHD trước dữ liệu xác nhận.

### Không ưu tiên

Đổi GNN/Transformer, chạy dài workflow location đơn, cài thêm engine quyền
trước khi hiểu nguồn dữ liệu, hoặc đưa BFLA/lateral/posture/hijack vào positive
BOLA. Những cách này chưa giải quyết nút thắt và có thể lệch đề cương.

## 7. Trạng thái khi kết thúc lượt research

- Bounded live probe đã dừng đúng khi tạo report lỗi; 0 measurement own/foreign,
  0 report mới được xác nhận. Không gọi nó là pilot BOLA thành công.
- Đã có patch ACL candidate và 6 ca OPA offline đạt; chưa deploy candidate.
- Đã xuất raw log cho khoảng probe, có export audit/hash; raw chỉ là evidence
  kiểm lỗi, không nhập tập train/calibration/test.
- Runtime snapshot trước/sau đã được đối chiếu và source freeze kiểm lại.
- Chưa có kết quả A+B mới; không hứa “sửa ACL xong B chắc thắng”.

Kết luận thực dụng: **đã có lỗi cụ thể cần xử lý để thực hiện phép thử đúng và
đầy đủ hơn. Chưa có bằng chứng rằng chỉ sửa lỗi đó sẽ làm B đóng góp BOLA.**

## Cập nhật sau khi người dùng yêu cầu triển khai bản sửa

Trạng thái “candidate chưa deploy” ở phần research bên trên là trước yêu cầu
sửa. Bản sửa callback hiện đã được triển khai và kiểm chứng: 36 ca OPA, 4 ca
mesh deny, 2 report tạo thành công và 8 read có trace/body đúng. Chi tiết và
ranh giới dữ liệu tại [SUA-WORKSHOP-CALLBACK-2026-11-16.md](SUA-WORKSHOP-CALLBACK-2026-11-16.md).
Không nâng kết quả probe thành bằng chứng A+B>A.
