# Audit hệ thống theo tiêu chí đề cương — 16/11/2026

## Kết luận và phạm vi

Hệ thống có hạ tầng Zero Trust đang hoạt động, collector pilot đã được kiểm
live và nhánh feature A/B tách nguồn. **Chưa đủ bằng chứng nghiệm thu toàn đề
cương.** Các điểm chặn gồm một lỗi BFLA đọc đã xác nhận live, collector chính
chưa hoàn thiện, công cụ đếm/đo có lỗi, chưa xác nhận đóng góp B và chưa có
shadow hợp lệ với schema mới.

Audit đọc đề cương PDF trang 5–7, source policy/BFF/collector/feature/evaluator/
scorer/incident analyzer, cấu hình hai cluster và trạng thái Envoy của 7 workload.
Đã chạy toàn bộ 139 unittest, các phản ví dụ offline, probe GET bằng tài khoản
thường, kiểm artifact 25 chunk lịch sử, và chaos OPA rồi khôi phục. Không huấn
luyện/chọn model trên test, không tạo campaign và không gửi thông báo thủ công.
Các probe/chaos được giữ riêng khỏi dữ liệu ML. Đây không phải audit mọi thành
phần cloud/IAM/OS hoặc chứng minh mọi request trong tương lai đều an toàn.

Evidence root: `results/full-thesis-audit-20261116/`.

## 1. Đối chiếu yêu cầu nghiệm thu

| Yêu cầu của đề cương | Bằng chứng hiện có | Trạng thái |
|---|---|---|
| mTLS SPIFFE và PDP cho lời gọi dịch vụ nội bộ | 7 workload ứng dụng có SVID và ext_authz active, fail_open=false; các phép thử gateway/mesh đã có | Có bằng chứng trong phạm vi HTTP ứng dụng, chưa chứng minh 100% toàn bộ dependency/protocol |
| Chặn BFLA, lateral, posture không đạt yêu cầu | Có các phép chặn thật; nhưng GET admin trả dữ liệu cho crapi-user, test deny còn hở | **Chưa đạt toàn phạm vi** |
| >=100 lần BOLA độc lập và >=150h nền | Lịch sử ghi 161 BOLA, 154,1735h elapsed; dữ liệu mới là pilot | Chưa xác minh quy mô nền qua QA và tính độc lập cho thiết kế đã sửa |
| A+B recall>=0,80 tại FPR1%, hơn A và luật ngưỡng với CI95 ΔPR-AUC dương | Có evaluator mới và development cũ; B_CORE hằng trên pilot location | **Chưa có confirmation hợp lệ schema mới** |
| Holdout recall>=0,70, đối chứng âm gần base rate | Có code kiểm variant; chưa có kết quả xác nhận mới | Chưa đạt bằng chứng |
| Overhead nội cụm <=20ms p99; WAN báo riêng | Có benchmark 2.000 mẫu/cấu hình và số WAN; kết luận “cận trên p99” sai về phép suy luận | Chưa đủ kết luận định lượng |
| Dịch vụ shadow, cảnh báo có evidence, không tự thực thi | Analyzer/risk API hoạt động; scorer schema mới chỉ batch; shadow cũ không có cửa sổ eligible | Chưa đủ nghiệm thu vận hành |
| IaC, policy, generator, dữ liệu và báo cáo tái lập | Source graph, Rego/netpol generated, hash/provenance đã có | Có nền tảng; cần release/protocol mới thống nhất sau sửa |

Đề cương cho phép rà soát tiêu chí sau shadow; đó không phải quyền tự đổi primary,
nguồn feature hoặc target sau khi xem kết quả.

## 2. P0 — lỗi BFLA đọc thật phải sửa trước freeze tiếp theo

`victim01` có role `crapi-user`, không có `crapi-admin`, gọi:

```
GET /workshop/api/management/users/all?limit=1
→ HTTP 200, users_returned = 1
```

Loki xác nhận edge→waf, waf→bff và bff→workshop đều OPA allow. Source image
`AdminUserView.get` lấy toàn bộ UserDetails; BFF `_rbac_ok` trả True cho GET
trước khi xét admin prefix. Rego `role_read_ok` cũng không loại admin path.
Bộ `tests/crapi_bfla.sh` hiện chỉ có các ca POST/DELETE/PUT nên bỏ sót GET.

**Sửa:** áp admin-prefix trước nhánh đọc ở cả BFF và OPA, hoặc tách rule đọc
admin rõ ràng. Không áp mechanic-only GET tràn sang report owner vì đó là
ngữ nghĩa khác. Ma trận role×method×endpoint phải có normal user bị deny,
admin được allow ở chức năng admin thật, và user vẫn đọc nghiệp vụ của mình.
Kiểm OPA decision trực tiếp và request thật, không chỉ dựa HTTP403 do BFF.

Evidence: `bfla-read-probe.json`, `bfla-read-evidence.json`, raw export được bảo
vệ ở `bfla-raw/`, source image chọn lọc ở `deployed-source/`. Response chỉ
lưu hash/cấu trúc/số bản ghi trong báo cáo; token không xuất ra báo cáo.
Đây là BFLA của mặt phẳng policy, không đưa thành positive BOLA cho ML.

## 3. P0 — collector đang là pilot, chưa phải collector chính

### 3.1 Report đã chạy live nhưng pipeline verified vẫn chặn

Callback report đã sửa ở lượt trước và probe có 2 report/8 read với coverage
100%. Tuy nhiên `matched_bola_v3.make_plan` chỉ nhận vehicle_location;
`verified_bola_collector.replay` cũng từ chối workflow khác. Vì vậy không thể
chỉ bật report trong JSON rồi thu chính.

**Sửa:** version collector mới có report response/evidence contract: report ID,
VIN/vehicle, quyền theo action, owner/assigned mechanic khi áp dụng, request và
response hashes; replay được cả own/foreign. Không đưa fixture/owner map vào
feature. Cần pilot end-to-end qua exporter→labeler→feature→prepare, không chỉ
chạy GET trả200.

### 3.2 Nhãn chính đang chỉ nhận exploit thành công

`collection_quality.validate` yêu cầu measurement HTTP200; collector dừng khi
outcome không đúng benign/attack theo pair. Điều này hợp lý cho feasibility,
nhưng đề cương gán positive theo request phát sinh từ lượt attack.

**Sửa:** tách `attack_origin` khỏi `exploit_outcome` (success/blocked/failed/
unverified/infrastructure_error), khai báo cohort chính/phụ trước thu. Không
đổi failed attempt thành benign hoặc chỉ chọn successful sau khi xem điểm.
Session/token/endpoint lỗi phải có QA reason và quyết định giữ/loại đã khóa.

### 3.3 Request nội bộ và nền hỗn hợp chưa có contract đầy đủ

Callback có ID riêng, không có correlation ID cha; entity vẫn gán được nhưng
per-request graph không tự có causal edge. `RequestLabels.label` trả attack_idle
khi có HTTP event không khớp ledger hoặc nhiều scored episode trong cửa sổ.
Đợt mới cần xử lý child/background events nếu không sẽ mất cửa sổ hợp lệ.

**Sửa:** khai báo semantics theo entity/window; chỉ dùng parent–child khi có
propagation được kiểm, không nối bằng timestamp gần nhau. Nền cùng actor và
workflow cần ledger/QA, benign khó và history>=2h. Báo exclusions theo nhãn,
actor và workflow để phát hiện selection bias. Giữ window300/step60.

## 4. P0 — công cụ nghiệm thu dữ liệu đang có hai lỗi

`tests/audit_thesis_dataset.py` dùng `len(unique)>=100` trên mọi family và cộng
thời lượng valid chunks trực tiếp.

Phản ví dụ đã chạy:

- 100 BFLA, 0 BOLA, 150h elapsed → `volume_criteria_pass=True`.
- Hai chunk75h trùng toàn bộ khoảng thời gian → báo150h, trong khi union75h.

**Sửa:** đếm đúng BOLA theo cohort đã khóa; tính union exposure, loại gián đoạn,
QA lỗi và phân biệt wall-clock với actor-hours. Không cộng nhiều worker thành
nhiều giờ nền nếu định nghĩa yêu cầu thời gian thật. Xác minh raw/export coverage
và sức khỏe generator trước cộng giờ. Tính độc lập không thể chỉ bằng UUID mới:
phải có sampling unit, actor/object/pair/time-block và phân tích phụ thuộc.

**Không diễn giải sai artifact cũ:** audit lại dữ liệu thật có 25 valid chunks,
161 BOLA, elapsed và union đều154,1735h, không phát hiện overlap thật ở tập này.
Hai phản ví dụ chứng minh công cụ có hở, không chứng minh tập thật đã cộng trùng.
Số154h vẫn chưa tự là154h nền đại diện qua QA hoặc đủ cho thiết kế đã sửa.

Evidence: `counterexamples.json`, `historical-volume-recheck.json`, script
`reproduce_findings.py` có thể chạy lại không sinh traffic.

## 5. P0/P1 — đóng góp B vẫn là giả thuyết cần kiểm chứng

Nhánh `feature_contract.py` đã sửa nguồn A và quyết định B; không gọi nó là
legacy vẫn trộn A. Test tách nguồn/dedup/unknown/future window đang có và đạt.
Pilot location mới có159 cửa sổ episode hợp lệ; cả7 cột B_CORE đều hằng số.
Sửa callback không tự làm own/foreign khác graph hay PDP decision.

**Việc cần làm:** pilot đa workflow đối chứng cùng actor/route/familiarity/pace,
đủ benign khó và mixed background; giữ A có user–object đầy đủ và B_CORE chính.
Đối chứng thêm A_strong và cùng observation deadline. Tìm đóng góp còn lại sau
HTTP, chẳng hạn loại false positive do ngữ cảnh nội bộ thực sự khác. Biến thiên
B không tự là thông tin bổ sung; B hằng thì không có thông tin biến thiên trên
cohort đó. Không làm yếu A, đưa marker/role/cloud riêng vào attack, đổi sang
lateral/BFLA/hijack hoặc chọn lại primary sau confirmation.

Evaluator mới có temporal buffer>=7500s, history>=2h, pair không qua partition,
threshold chỉ từ calibration negatives, 4 recipe và baseline, block bootstrap,
TreeSHAP và missingness/negative controls. Đây là phần đã làm đúng, nên giữ.
Chưa có collection/sampling plan thực gắn với campaign mới; `confirm` hiện ghi
sampling preregistration và proposal acceptance chưa được xác lập.

**Trước confirmation:** khóa sampling, feature/model/ngưỡng, input versions,
holdout behavior/code thật và số lượt/block. Với nhiều trial development phải
báo đầy đủ; không lấy CI của winner selection làm CI xác nhận. Một lượt shuffle
label cố định là diagnostic, chưa là tiêu chí negative control có tolerance/CI.

Kết quả legacy chỉ để đối chiếu: same-user FPR tại ngưỡng cũ2,08%, holdout recall
51,88% — chính nó cũng chưa đạt1%/70%. Vì legacy còn khác feature semantics,
không dùng số này kết luận cho model schema mới hoặc cho mọi khả năng B.

Cơ sở: [Arp et al.](https://www.usenix.org/conference/usenixsecurity22/presentation/arp),
[TESSERACT](https://www.usenix.org/conference/usenixsecurity19/presentation/pendlebury).
`average_precision_score` là average precision; cần ghi rõ cách gọi PR-AUC,
không trộn với tích phân trapezoid khác công thức. [scikit-learn](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.average_precision_score.html).

## 6. P1 — chưa xác lập p99 overhead<=20ms

Artifact `perf-formal.json` có2.000 mẫu/cấu hình, HTTP200 và hoàn nguyên policy.
Nhưng code tính `p99(full)-p99(app_only)=5,41ms`, gọi là “cận trên p99 overhead”
và khẳng định chắc chắn đạt. Hiệu hai marginal quantile không phải quantile
của overhead trên từng lời gọi, cũng không mặc nhiên là cận trên.

Phản ví dụ có overhead không âm đã chạy: p99(full)-p99(base)=0ms, trong khi
p99(overhead)=100ms. Đây là chứng minh toán học, không phải đo hệ thống này
thực sự có overhead100ms.

**Sửa:** xác định estimand rõ ràng. Nếu báo delta p99 giữa hai cấu hình thì đặt
đúng tên và CI, không gọi p99 added latency chắc chắn. Để kiểm added latency,
cần thiết kế matched/controlled hoặc instrumentation tách stage có căn cứ;
randomized repeated blocks, cùng workload/connection behavior, warmup và load,
health/HTTP codes, CPU throttling, raw samples, CI. Benchmark chạy riêng ngoài
campaign vì hiện công cụ tạm thay policy. Phân biệt chi phí cold handshake và
steady state; WAN báo riêng như đề cương. Không suy từ hiệu p99 âm của một
component rằng component có latency âm.

Nguồn phương pháp kiểm jitter/warmup/repeated values:
[pyperf](https://pyperf.readthedocs.io/en/latest/run_benchmark.html).

## 7. P1 — timeout và test fail-closed không khớp

Live Envoy ở cả7 workload có ext_authz `failure_mode_allow=false`, timeout600s.
Mesh provider không khai timeout nên dùng default. [Istio API](https://github.com/istio/api/blob/master/mesh/v1alpha1/config.proto).

Chaos thật: dừng3 replica OPA AWS, cả3 request bị403; script
`tests/chaos_opa_failover.sh` chỉ nhận503 nên báo nghi fail-open. Đã khôi phục
3 replica, legitimate request200 và snapshot trước/sau khớp.

**Sửa:** chốt status-on-error theo cấu hình, kiểm baseline200 → denied đúng mã/
reason lúc PDP hỏng → phục hồi200, không đồng nhất403 với fail-open. Cần thêm
trường hợp PDP bị treo/chậm; test scale0 chỉ chứng minh unavailable response,
không chứng minh deadline khi stall. Chọn timeout rõ theo latency budget và
p99/p99.9 quan sát được; timeout trần không phải ngưỡng overhead20ms. Không
thử treo10 phút trên campaign.

Evidence: `active-proxy-state.json`, `mesh-provider-config.json`,
`chaos-opa-failover.log`, `chaos-restoration.json`, `runtime-after-chaos.json`.

## 8. P1 — test posture/deny có thể báo pass giả

`tests/crapi_access_denied.sh` tính cả HTTP000 là denied và chỉ cần tổng denied
>=floor(total/2). Với9 lần timeout và5 POST từ bad device đều lọt200, gate vẫn
pass. Đã tái hiện arithmetic; chưa nói hệ thống live thực sự cho5 POST đó qua.

**Sửa:** không tính transport error thành PDP deny; mỗi case bắt buộc đạt,
đối chiếu enforcement log/request ID, fail/unknown khi thiếu evidence. Tách
BFF deny với PDP deny. Test role/method matrix cần cả GET/HEAD cho admin,
posture scope theo action được yêu cầu; không báo mọi GET bị chặn vì policy
hiện chỉ đòi strong posture cho write/sensitive actions.

## 9. P1 — online shadow của schema mới còn thiếu

- `bola_experiment.score` là batch scorer trên prepared dataset, luôn ghi
  deployment_ready=false. Chưa có Loki streaming featurizer/state/watermark
  cho schema mới. Hiện batch còn chấm mọi row, chưa có operational eligibility
  gate cho cold start/QA; không đưa thẳng nó làm service.
- `ml/score.py` là legacy dùng features_v2/export cũ; không được dùng để nghiệm
  thu model schema mới. Repeated closed window có thể được emit nhiều lần:
  đã tái hiện2 dòng alert cho1 entity/window. Artifact shadow thật đã kiểm
  hiện chưa có duplicate; phản ví dụ chỉ chứng minh lỗ hở code khi retry/restart.
- Các artifact shadow cũ tìm thấy chỉ có4/19/2 dòng, tất cả0 eligible windows.
  Stage log ghi rõ shadow24h bị dừng để nhường campaign. Không có số FPR vận
  hành hợp lệ từ0 eligible; không diễn giải0 cảnh báo là FPR0.
- Dataset schema mới ghi `availability_verified=false` và
  `background_hours_verified=false`. Event timestamp và counterfactual neo
  thời gian chưa chứng minh log đã tới detector đúng deadline.

**Sửa:** online path dùng cùng feature implementation/schema/bundle, rolling
history, late/missing policy, watermark/finalization, idempotent entity/window
ID, state recovery. Ghi event time/first available time/score time; A/B cùng
quyền quan sát. Đo shadow trên nền được QA, mẫu số unique eligible negatives,
alerts/hour sau dedup, coverage/abstention và detection delay. Có CI và số block,
không lấy overlapping windows làm thử độc lập. Đo ảnh hưởng tài nguyên lên
traffic dù scorer không nằm đường đồng bộ.

## 10. P1 — evidence cho ML chưa bám đúng cửa sổ

Analyzer/risk attachment từng được kiểm tích hợp thành công, response_capability
là false. Tuy nhiên `_collect_bundle` truy vấn quanh thời điểm nhận alert, không
quanh window_start/end đã chấm; `_post_alert` chỉ gắn thông tin window ở bước
risk attachment sau khi bundle đã được lấy. `_loki_range` lỗi trả[] nên không
phân biệt nguồn rỗng với thu thập lỗi.

Đã tái hiện hàm riêng với alert.ts năm2000 nhưng truy vấn quanh receipt time
năm2026. Không gửi mail thật trong phép thử này.

**Sửa:** alert contract mang model/version, entity và scored interval/request
IDs trước khi lấy evidence; query đúng khoảng, gắn coverage/partial/error và
idempotency. Có test alert đến muộn và source lỗi, sau đó end-to-end tới lab
sink. Giữ chỉ cảnh báo, không thêm tự động containment.

## 11. P2 — test, scope hạ tầng và tài liệu cần thống nhất

139 unittest hiện138 đạt,1 error: FakeClient trong test full v3 không có
last_seen theo client contract đã đổi, và chưa hỗ trợ đầy đủ keepalive/dashboard.
Đây là lỗi fixture regression, không chứng minh client live hỏng; cần sửa fixture
và chạy lại toàn suite trước release.

Runtime DB/cache/mailhog có các pod không sidecar; identity còn exclude SMTP1025.
OPA8181 PERMISSIVE có chủ đích cho GET/health, policy chặn API quản trị qua mesh.
OpenStack còn một PeerAuthentication PERMISSIVE chọn crapi-web nhưng không có
workload crapi-web đang chạy ở đó. Không gọi selector không match là bypass
đang xảy ra. Cần xác định rõ scope “100% lời gọi nội bộ” và liệt kê exception/
protocol; không tuyên bố toàn bộ dependency dùng mTLS/PDP chỉ từ7 HTTP workloads.

Freeze collection cũ hiện không khớp service_acl sau bản sửa callback — đây là
đúng cơ chế bảo toàn version, không sửa checksum cũ. Manifest policy mới đã đạt
nhưng chưa thay protocol collection/model. README đang trỏ runner freeze cũ;
cần một entrypoint release mới, một sơ đồ pipeline và ma trận evidence có ngày/
source hash, tách kết quả legacy/development/pilot/confirmation/shadow.

## 12. Thứ tự sửa để tránh thu lại nhiều lần

1. **Trước freeze policy:** sửa BFLA GET ở BFF+OPA, sửa tiêu chí test deny/chaos,
   chốt timeout và scope mTLS/PDP; regression role/method/route và live recovery.
2. **Trước thu mới:** collector report/background/label-origin-outcome, xử lý
   nội bộ, counter giờ/lượt đúng, versioned runner và protocol mới.
3. **Trước campaign chính:** pilot full pipeline + arrival-time QA; kiểm tín
   hiệu B sau HTTP controls và freeze feature/model/split/holdout/threshold.
4. **Trước kết luận ML:** confirmation tương lai đủ đơn vị độc lập/nền qua QA,
   báo CI/recall/FPR/holdout/negative controls trên cùng cohort; không chọn lại.
5. **Trước nghiệm thu vận hành:** benchmark có estimand hợp lệ, shadow schema
   mới đủ eligible windows, evidence đúng interval và đo ảnh hưởng thực tế.

Không có bản sửa code nào bảo đảm CI của A+B−A sẽ dương. Sửa công cụ và thiết kế
đảm bảo phép thử đúng; đóng góp B vẫn cần được dữ liệu độc lập chứng minh.
