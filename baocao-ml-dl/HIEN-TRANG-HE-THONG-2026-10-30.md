# HIỆN TRẠNG HỆ THỐNG — PHÁT HIỆN BOLA TRÊN NHẬT KÝ ZERO TRUST

Ngày: 2026-10-30 · Nhánh: `feat/phase-c-freeze-gate2` · Ứng dụng mục tiêu: OWASP crAPI

Tài liệu mô tả **hệ thống đang làm gì**: các thành phần, luồng dữ liệu, cách sinh và gán nhãn dữ liệu,
đặc trưng, mô hình, chấm điểm, cảnh báo. Không bàn lịch sử lỗi (xem `BAOCAO-TIEN-DO-2026-10-30.md`).

Nguồn: phần hạ tầng lấy từ README và kết quả kiểm toán Giai đoạn A; phần dữ liệu, đặc trưng, mô hình
lấy từ mã nguồn trong repo và số đo trên khúc `c0001`. Phiên làm việc này không truy vấn trực tiếp cụm
Kubernetes.

---

## Tóm tắt: hệ thống có gì, yêu cầu gì

Hệ thống có:

- Hạ tầng Zero Trust hybrid-cloud (AWS và OpenStack): danh tính workload SPIFFE/SPIRE, mTLS bắt buộc bằng Istio, quyết định ủy quyền tập trung ở OPA (fail-closed), Keycloak cho người dùng, chứng chỉ thiết bị, Loki/Grafana để gom log.
- Ứng dụng mục tiêu OWASP crAPI và bộ sinh lưu lượng: N1 (tải hợp lệ), N2 (nhiễu khó), A (chiến dịch tấn công, trọng tâm là BOLA).
- Đường xử lý dữ liệu: log Envoy, OPA, BFF → Loki → cửa sổ 5 phút trượt 1 phút theo từng thực thể → bảng 26 đặc trưng → XGBoost → chấm điểm shadow mode → cảnh báo kèm bằng chứng (chỉ thông báo, không tự thực thi).

Yêu cầu theo đề cương:

- Hạ tầng: 100% lời gọi nội bộ qua mTLS và PDP; BFLA, lateral movement, thiết bị không đạt posture bị chặn.
- Dữ liệu: tối thiểu 150 giờ nền và 100 lượt tấn công độc lập.
- Mô hình: cấu hình A+B đạt recall ≥ 0,80 tại FPR 1% cho BOLA, vượt baseline và cấu hình A, CI bootstrap 95% của chênh lệch PR-AUC không chứa 0.
- Độ tin cậy: recall ≥ 70% trên biến thể chưa thấy; đối chứng âm cho PR-AUC xấp xỉ base rate.
- Vận hành: độ trễ phụ trội ≤ 20 ms ở p99; cross-cloud báo riêng; chấm điểm không nằm trên đường xử lý đồng bộ.

Nhóm đặc trưng A và B:

- Nhóm A (14 đặc trưng): đặc trưng HTTP thông thường (số request, tỉ lệ 4xx/5xx, số path, entropy, nhịp gọi, bytes, độ trễ) cộng đặc trưng gắn người dùng với mã đối tượng (số mã đối tượng khác nhau, mã đối tượng chưa từng thuộc tập truy cập của người dùng). Đây là những gì quan sát được nếu chỉ nhìn tầng HTTP.
- Nhóm B (12 đặc trưng): đặc trưng chỉ có trong môi trường Zero Trust, lấy từ danh tính workload và quyết định của PDP: số danh tính đích, cặp gọi chưa từng thấy, tỉ lệ bị PDP từ chối, đặc trưng cross-cloud suy ra từ SPIFFE ID. Có thêm 5 cột nhóm tự thêm (stepup_present, posture_bad, n_route, n_route_new_ent, edge_entropy).
- Ba cấu hình so sánh: baseline (luật ngưỡng đơn), chỉ nhóm A, và nhóm A+B. Mục đích là trả lời câu hỏi trung tâm của đề tài: thêm nhật ký danh tính và ủy quyền (nhóm B) có giúp phát hiện BOLA tốt hơn so với chỉ nhìn HTTP (nhóm A) hay không.
- Hiện tại: ở dữ liệu nhỏ (gate4), nhóm A đã rất mạnh (AUC đơn lẻ của n_obj_new 0,978) còn A+B không vượt A. Trên khúc thật c0001, cả A và B đều yếu vì dữ liệu bị pha loãng bởi nhiễu N2. Nhóm B còn có lý do cấu trúc để yếu: BOLA là truy cập hợp lệ nên PDP không đổi hành vi. Vì vậy chỉ kết luận được đóng góp của B sau khi thu dữ liệu sạch; nếu A+B không vượt A thì đó vẫn là kết quả hợp lệ nếu báo cáo trung thực kèm phân tích nguyên nhân.

## Giải thích nhanh: crAPI và BOLA

crAPI. OWASP crAPI ("Completely Ridiculous API") là ứng dụng microservices mã nguồn mở do OWASP phát hành, cố ý chứa lỗ hổng API để học và thử nghiệm. Trong hệ thống này crAPI gồm các dịch vụ: identity (đăng ký, đăng nhập, xe của người dùng, đi kèm PostgreSQL), community (bài đăng), workshop (cửa hàng, đơn hàng, thợ máy), web (giao diện) và mailhog. Có ba vai trò: người dùng thường (crapi-user), thợ máy và admin. Đề tài dùng crAPI thay vì tự viết ứng dụng để lỗ hổng do cộng đồng định nghĩa chứ không do nhóm tự đặt, đồng thời có nhiều dịch vụ gọi nhau thật qua mạng. Lỗ hổng của ứng dụng được giữ nguyên có chủ đích; phần đóng góp nằm ở lớp Zero Trust và lớp phát hiện bao quanh.

BOLA (Broken Object Level Authorization, OWASP API1:2023). Người dùng hợp lệ đổi mã định danh của một đối tượng trong request để đọc dữ liệu không thuộc về mình. Request vẫn đúng cú pháp, mang token hợp lệ và gọi đúng endpoint mà vai trò của họ được phép; chỉ sai ở chỗ bản ghi đó thuộc người khác. Vì vậy WAF không có chữ ký để bắt và PDP không có cơ sở để từ chối.

Cách BOLA được thực hiện trong repo (tests/crapi_bola.sh):

1. Kẻ tấn công đăng nhập bằng một tài khoản thường hợp lệ (testuser01, testuser02, merchant01 luân phiên).
2. Đọc bài đăng ở community: mỗi bài lộ vehicleid (mã xe) của tác giả.
3. Gọi GET /identity/api/v2/vehicle/{vehicleid}/location với mã xe của người khác (nạn nhân).
4. Chỉ tính là BOLA thành công khi response là 200 và chủ xe khác kẻ tấn công.

Có hai nhịp tấn công: burst (nhanh, dùng để huấn luyện) và slow_drip (chậm, kéo dài khoảng 30 phút, dùng làm biến thể chưa thấy để kiểm tra). Số nạn nhân mỗi lượt là 2, 3, 8 hoặc 10.

Điểm bất thường duy nhất mà log nhìn thấy: trong thời gian ngắn, người gọi chạm nhiều mã đối tượng mà trước đó họ chưa từng truy cập. Đó là lý do nhóm A có các đặc trưng n_obj và n_obj_new.

## 1. Mục đích

Hệ thống kiểm chứng giả thuyết: **nhật ký danh tính workload và quyết định ủy quyền của hạ tầng Zero Trust
giúp phát hiện BOLA** (truy cập hợp lệ về phương thức nhưng sai chủ sở hữu bản ghi) mà chính sách tĩnh
không chặn được. Đầu ra gồm: bộ dữ liệu log có nhãn, mô hình XGBoost ba cấu hình, dịch vụ chấm điểm ở
shadow mode, và cảnh báo kèm bằng chứng cho người vận hành.

## 2. Hạ tầng Zero Trust

Triển khai hybrid-cloud: **AWS** (K3s) phía biên và **OpenStack** (K3s) phía định danh/dữ liệu, nối bằng
WireGuard; dựng bằng Terraform, Ansible, K3s.

| Chức năng | Thành phần | Hành vi |
|---|---|---|
| Danh tính workload | SPIFFE/SPIRE, trust domain `ztlab.local` | SVID X.509 TTL 1 giờ, tự gia hạn |
| Danh tính người dùng | Keycloak (OIDC/PKCE) trên OpenStack | Step-up OTP (`acr=high`) cho hành động nhạy cảm |
| Tư thế thiết bị | Device CA + chứng chỉ client | Traefik yêu cầu mTLS phía client; tư thế nằm trong chứng chỉ |
| Biên | Traefik → WAF (ModSecurity/CRS, `DetectionOnly`) → BFF | BFF là điểm vào duy nhất, đổi token, kiểm tư thế |
| PEP | Istio 1.22.3, `PeerAuthentication STRICT` | mTLS bắt buộc giữa mọi dịch vụ |
| PDP | OPA qua `ext_authz`, `CUSTOM AuthorizationPolicy` | Đánh giá từng request, **fail-closed** (OPA lỗi → 503) |
| Admission | OPA Gatekeeper | Chặn container vi phạm khi tạo pod |
| Ứng dụng | crAPI: identity (+PostgreSQL), community, workshop, web | identity ở OpenStack; các dịch vụ còn lại ở AWS |
| Quan sát | Promtail → Loki, Grafana, Prometheus, `incident-analyzer` | Gom log hai cụm về Loki |

Chính sách Rego: `opa/crapi-policies/{zta_crapi,service_acl,crosscloud_crapi}.rego`. ACL dịch vụ sinh từ
`policy/service-graph-crapi.yaml`.

**Luồng một request.** Thiết bị (có chứng chỉ) → Traefik → WAF (ghi nhận) → BFF → Envoy sidecar (mTLS bằng
SVID) → OPA đánh giá → dịch vụ đích. Mỗi bước sinh log: access log Envoy, decision log OPA, audit log BFF.

**Phạm vi chặn.** PDP chặn BFLA, lateral movement và truy cập từ thiết bị không đạt tư thế vì quan hệ quyền
giữa endpoint là cố định. **PDP không chặn BOLA**: lời gọi đúng endpoint, đúng quyền, chỉ sai bản ghi.
WAF ghi nhận SQLi (đối chứng) nhưng không phát hiện BOLA. Đây là khoảng trống mà mô hình ML nhắm tới.

## 3. Nhật ký được thu

| Luồng | Nguồn | Trường chính |
|---|---|---|
| `envoy-access` | Envoy | method, path, response_code, response_time, bytes_sent, trace_id, svid, source_ip |
| OPA decision log | OPA | decision, action, resource, svid (nguồn), destination_principal, device_posture, step_up |
| `bff-audit` | BFF | event, sid, request_id, username, roles, acr, path, status |
| `posture-agent` | agent tư thế | workload, compliant, reasons |
| Keycloak | Keycloak | `LOGIN_ERROR` |

Ghép sự kiện: Envoy ↔ OPA theo (thời điểm, principal, method, path); người dùng gán qua cookie phiên BFF
(`sid`) hoặc JWT. Khoảng 47% sự kiện OPA không có user vì là hop dịch vụ–dịch vụ.

## 4. Sinh lưu lượng và thu dữ liệu

### 4.1 Ba nguồn lưu lượng chạy đồng thời

| Nguồn | Nội dung | Script |
|---|---|---|
| **N1** | Tải hợp lệ, nhịp ngẫu nhiên, phiên rải qua nhiều tài khoản (buyer, viewer, mechanic) | `crapi_load_n1.sh` |
| **N2** | Nhiễu khó: thử lại, bỏ dở step-up, sai vai trò, hết phiên, suy giảm tư thế thiết bị | `crapi_noise_n2.sh` |
| **A** | Chiến dịch tấn công theo `policy/variant-split.yaml` (đóng băng): bola, bfla, brute_force, large_response, lateral_movement, access_denied_spike, privilege_escalation; 25 biến thể | `crapi_campaign_phaseb.sh` |

- **Mục tiêu ML là họ `bola`.** Các họ còn lại là phép thử của mặt phẳng chính sách và nhiễu đối kháng.
- **Chia nhóm theo nhịp**: `burst` → train, `slow_drip` → holdout (biến thể chưa thấy). Bề rộng nạn nhân
  (2, 3, 8, 10) biến thiên trong cả hai nhóm.
- **Kẻ tấn công BOLA luân phiên 3 tài khoản** (`testuser01`, `testuser02`, `merchant01`, cùng vai trò
  `crapi-user`) qua `CRAPI_ATTACKER_POOL`, `BOLA_WEIGHT=3`.
- **N2 phân bố**: `N2_ATTACKER_PCT=10`% phiên N2 chạy trên 3 tài khoản tấn công, còn lại trên `victim01..15`.
- **Giãn cách**: các lượt chạy tuần tự, cách nhau ≥600 giây ở đợt dài để cửa sổ đặc trưng không chứa cả
  burst lẫn slow_drip.
- **Nhãn gán ngoại tuyến** từ `tests/runs.jsonl` theo (thực thể, [t_start, t_end]); không chèn marker vào
  lưu lượng.

### 4.2 Vòng thu (`tests/phaseb_collect_loop.sh`)

1. **Preflight** (`crapi_preflight`, Loki, decision log đang chảy); thất bại thì dừng chờ người can thiệp.
2. **Khúc** dài `CHUNK_MINUTES=370` phút: chạy N1, N2, chiến dịch A; ghi `runs.jsonl`.
3. **Kiểm khúc**: non-200 của N1 > 1% thì dừng khúc; hậu kiểm Loki (liên tục, không gap).
4. **Hậu kỳ**: export `envoy/opa/bff.jsonl.gz`, kiểm không rỗng, tạo bảng đặc trưng.
5. **Quy tắc dừng**: tỉ lệ aborted > 20% trong một khúc (khi có ≥5 lượt), khúc `low_quality`, `bff=0`, hoặc
   3 khúc `gap` liên tiếp.
6. **Gate cộng dồn** chạy một lần khi đủ `TARGET_HOURS=150`.

Mỗi khúc kết thúc ở một trạng thái: `valid`, `gap` (log không liên tục), `aborted`, `low_quality`. Chỉ khúc
`valid` được cộng giờ.

## 5. Đặc trưng (`ml/features_v2.py`)

- **Đơn vị**: cửa sổ 300 giây, trượt 60 giây, theo từng thực thể (người dùng hoặc workload).
- **Nhãn**: `attack` khi cửa sổ chứa ≥1 request thuộc một lượt tấn công; `benign_noise` khi chồng thời gian
  với một lượt N2; `attack_idle` (trong lượt tấn công nhưng không có request của lượt) bị loại khỏi train và test;
  còn lại `benign`.
- **Tính nhân quả**: các đặc trưng "chưa từng thấy" chỉ dựa trên sự kiện trước cửa sổ.

**Thực thể là người dùng (tên đăng nhập, gán qua cookie phiên BFF hoặc JWT) hoặc workload (danh tính SPIFFE). Mỗi dòng của bảng đặc trưng là một cặp (thực thể, cửa sổ 5 phút). Mọi đặc trưng được tính từ log thô do hệ thống tự sinh ra: access log Envoy, decision log OPA và audit log BFF (xem mục 3).

Nhóm A — 14 đặc trưng HTTP và đối tượng. Đây là những gì quan sát được nếu chỉ nhìn tầng HTTP.

| Đặc trưng | Ý nghĩa | Lấy từ |
|---|---|---|
| n_req | Số request phân biệt của thực thể trong cửa sổ (đếm theo mã request) | Envoy (trace_id), bổ sung từ OPA |
| pct_4xx, pct_5xx | Tỉ lệ response lỗi phía client (4xx) và phía server (5xx) | Envoy (response_code) |
| n_path | Số đường dẫn khác nhau, sau khi chuẩn hóa các tham số (UUID, số) | Envoy (path) |
| path_entropy | Mức đa dạng của phân bố đường dẫn (entropy): cao nghĩa là gọi nhiều loại path | Envoy (path) |
| rw_ratio | Tỉ lệ request đọc (GET, HEAD, OPTIONS) trên request ghi (POST, PUT, PATCH, DELETE); nếu không có request ghi thì bằng số request đọc | Envoy (method) |
| gap_mean, gap_cv | Khoảng cách trung bình giữa hai request liên tiếp (giây) và hệ số biến thiên của nó; đo nhịp gọi (người dùng thật không đều, script thường đều) | Envoy (timestamp) |
| bytes_sum, bytes_max | Tổng và lớn nhất dung lượng response; phát hiện lấy nhiều dữ liệu | Envoy (bytes_sent) |
| rt_p95 | Phân vị 95 của thời gian phản hồi | Envoy (response_time) |
| n_obj | Số mã đối tượng khác nhau mà thực thể truy cập (UUID, dạng /tài-nguyên/số, mã chuỗi, tham số có đuôi _id) | Trích từ path và query của request (Envoy, OPA) |
| n_obj_new | Số mã đối tượng chưa từng thuộc tập truy cập của chính thực thể này; chỉ dựa vào quá khứ nên không lộ thông tin tương lai | Như n_obj, cộng lịch sử truy cập mang qua các khúc |
| frac_obj_new | Tỉ lệ n_obj_new trên n_obj | Tính từ hai cột trên |

Nhóm B — 12 đặc trưng chỉ có trong môi trường Zero Trust, dựa vào danh tính workload và quyết định của PDP. Các đặc trưng có dấu (*) là phần nhóm tự thêm, không có trong danh sách của đề cương.

| Đặc trưng | Ý nghĩa | Lấy từ |
|---|---|---|
| n_dst | Số danh tính đích (SPIFFE ID của workload nhận request) khác nhau | OPA (destination_principal) |
| n_pair | Số cặp (nguồn, đích) khác nhau; luôn bằng n_dst vì mỗi thực thể chỉ có một nguồn | OPA (svid, destination_principal) |
| n_pair_new | Số cặp (nguồn, đích) chưa từng thấy trên toàn hệ thống trước cửa sổ | OPA, cộng lịch sử toàn hệ thống |
| deny_count, deny_rate | Số và tỉ lệ request bị PDP từ chối (decision = false) hoặc trả 401/403 | OPA (decision), Envoy (response_code) |
| xcloud_ratio | Tỉ lệ lời gọi vượt ranh giới OpenStack–AWS, suy ra từ SPIFFE ID có dạng spiffe://ztlab.local/<cloud>/<dịch vụ> | OPA (svid, destination_principal) |
| n_xcloud_pair_new | Số cặp gọi cross-cloud chưa từng thấy | OPA, cộng lịch sử |
| stepup_present (*) | Bằng 1 nếu trong cửa sổ có xác thực bước hai (acr=high) | BFF audit (acr), OPA (step_up) |
| posture_bad (*) | Bằng 1 nếu tư thế thiết bị không đạt (khác compliant, not_reported, unknown) | OPA (device_posture) |
| n_route (*) | Số tuyến (đích, đường dẫn) khác nhau | OPA |
| n_route_new_ent (*) | Số tuyến mới đối với riêng thực thể này (khác n_pair_new, tính toàn hệ thống) | OPA, cộng lịch sử theo thực thể |
| edge_entropy (*) | Mức đa dạng của phân bố cạnh gọi (nguồn → đích) | OPA |

Theo đề cương, nhóm B gồm: số đích khác nhau, cặp gọi chưa từng thấy, tỉ lệ bị PDP từ chối, và hai đặc trưng cross-cloud. n_pair luôn bằng n_dst (xem trên).

Các đặc trưng định danh cụ thể (path, mã đối tượng, username) không đưa vào bảng, để tránh rò rỉ nhãn.

## 6. Huấn luyện và đánh giá (`ml/evaluate.py`)

| Mục | Cách làm |
|---|---|
| Mô hình | XGBoost |
| Ba cấu hình | baseline (luật ngưỡng đơn trên `deny_rate` và `n_obj_new`), chỉ nhóm A, nhóm A+B |
| Chia dữ liệu | Theo thời gian, theo khúc, có khúc đệm chống rò rỉ; khúc train cuối làm validation |
| Ngưỡng | Chọn tại FPR 1% trên validation, không chọn trên test |
| Chỉ số chính | PR-AUC; recall tại FPR 1% theo cửa sổ 5 phút |
| Chỉ số phụ | Recall theo lượt tấn công; `detection_delay` (trung vị, p90, max) |
| So sánh | Bootstrap theo khối (n=1000) cho chênh lệch PR-AUC: A+B − A, A+B − baseline |
| Kiểm shortcut | Đối chứng âm (PR-AUC so với base rate); biến thể chưa thấy (bỏ `holdout:*` khỏi train) |
| Giải thích | SHAP qua `pred_contribs` của XGBoost |
| Phạm vi | `all`, `user`, `same-user` (phép kiểm bổ sung của nhóm, không có trong đề cương) |

Tiêu chí đạt (đề cương): recall A+B ≥ 0,80 tại FPR 1%; vượt baseline và A với CI không chứa 0; recall ≥ 0,70
trên biến thể chưa thấy; đối chứng âm ≈ base rate. Mặc định cần ≥6 khúc để chạy.

## 7. Chấm điểm và cảnh báo

**`ml/score.py` (shadow mode)**
- Kéo log gần nhất từ Loki, tính đặc trưng cùng cửa sổ 300/60 giây, chấm điểm bằng mô hình đã đóng gói
  (`evaluate.py --save-model`), so với ngưỡng FPR 1%.
- Chạy song song, **không nằm trên đường xử lý request**. Ghi mọi điểm vào
  `results/c4/shadow/shadow_scores.jsonl`.
- Mặc định chỉ ghi. Với `--post`, cửa sổ vượt ngưỡng được gửi tới `incident-analyzer`:
  `POST /alerts` (tạo gói bằng chứng, `attack_type=bola`) rồi `POST /evidence/{id}/risk-score` (gắn điểm).

**`incident-analyzer`**
- Nhận cảnh báo từ Grafana (`/grafana-webhook`) hoặc từ ML (`/alerts`).
- Truy vấn Loki ±cửa sổ quanh thời điểm cảnh báo, đóng gói bằng chứng, chấm điểm ưu tiên (theo loại tấn công,
  mức nghiêm trọng, số dòng log), gửi email.
- **Chỉ thông báo, không có năng lực phản ứng**: không client Kubernetes, không playbook, không chặn IP,
  không thu hồi phiên; ServiceAccount không có RBAC.

## 8. Trạng thái hiện tại

| Hạng mục | Giá trị |
|---|---|
| Dữ liệu hợp lệ của đợt thu thật | 6,167 giờ (1 khúc `valid`: `c0001`); 17 lượt tấn công thành công, trong đó 7 BOLA |
| Khúc `c0002` | Trạng thái `gap`, 0 giờ (hậu kiểm Loki thất bại) |
| Vòng thu | Đã dừng ở preflight lúc 02:12Z ngày 30/10; phiên tmux `real` còn tồn tại |
| Mục tiêu đề cương | 150 giờ, ≥100 lượt tấn công độc lập |
| Bảng đặc trưng `c0001` | 10.674 dòng (benign 9.576; benign_noise 862; attack 195; attack_idle 41) |
| Mô hình | Chưa chạy trên dữ liệu thật; gate4 (dữ liệu nhỏ, 8 lượt BOLA): PR-AUC A 0,9728 / A+B 0,9446, A+B không vượt A |
| Overhead PDP | p99 4,37 ms (AWS), 1,45 ms (OpenStack); overhead đầu-cuối chưa chứng minh |
| `score.py` / `incident-analyzer` | Luồng `/alerts` + `/risk-score` đã nối; thử với server giả, chưa thử với `incident-analyzer` thật |
| Đóng băng (`results/real/FROZEN.sha256`) | `features_v2.py`, `evaluate.py`, `variant-split.yaml` khớp; `score.py` lệch do sửa ngày 30/10 |
| Thay đổi chưa commit | `ml/score.py`, 2 script đường hầm, 4 script thu (`crapi_noise_n2.sh`, `phaseb_*`), sổ tiến độ |

**Đo trên `c0001`:** dữ liệu vận hành sạch (N1 chỉ 0,054% non-200, không gap), nhưng tín hiệu BOLA trong bảng
đặc trưng yếu: AUC đơn lẻ của `n_obj_new` là 0,512 (gate4: 0,978). Nguyên nhân: 97,8–98,6% cửa sổ của ba tài
khoản tấn công chạm nhiễu N2, request BOLA chỉ chiếm 1–24% sự kiện trong cửa sổ dương. Cách phân bố N2
(`N2_ATTACKER_PCT=10`) đã sửa nhưng **chưa kiểm chứng trên hạ tầng thật**.

## 9. Giới hạn đã biết

- Một trust domain SPIFFE chung, không federation: OPA cross-cloud không nhận được danh tính nguồn từ cụm
  kia; hai đặc trưng cross-cloud gần như hằng số (`xcloud_ratio` = 0 ở ~70% cửa sổ).
- Tư thế thiết bị chưa tích hợp EDR; phân đoạn L4 (NetworkPolicy) không biểu diễn được ràng buộc "dịch vụ nào
  gọi dịch vụ nào" trong cùng namespace.
- Họ `lateral_movement` không sinh cửa sổ attack; `large_response` bị abort mỗi khúc (exfil ~461 KB, cần >1 MB).
  Cả hai nằm ngoài mục tiêu ML.
- BOLA không đổi hành vi ở tầng PDP nên nhóm B không có lý do cấu trúc để phân biệt BOLA; đóng góp của B
  chỉ kết luận được sau khi có dữ liệu sạch.
- Phép kiểm `same-user` cần đủ mẫu dương và âm; chưa đủ ở các đợt đã chạy.

## 10. Những gì hiện có

### 10.1 Mã nguồn và công cụ

| Thành phần | Vị trí | Trạng thái |
|---|---|---|
| Hạ tầng Zero Trust | terraform/, ansible/, k8s/, spire/, opa/, scripts/ | Giai đoạn A hoàn thành, đã kiểm toán thực thi |
| Sinh lưu lượng và thu dữ liệu | tests/crapi_load_n1.sh, crapi_noise_n2.sh, crapi_campaign_phaseb.sh, phaseb_collect_loop.sh, collect_chunked.py | Dùng được; thay đổi N2 mới sửa, chưa kiểm chứng trên cụm thật |
| Đặc trưng | ml/features_v2.py | Chạy được (đã dựng 10.674 dòng cho c0001) |
| Huấn luyện và đánh giá | ml/evaluate.py | Đủ 3 cấu hình, bootstrap, đối chứng âm, biến thể chưa thấy, SHAP; chưa chạy trên dữ liệu thật |
| Chấm điểm shadow | ml/score.py | Viết xong; luồng cảnh báo đã sửa 30/10; chưa thử với incident-analyzer thật |
| Cảnh báo kèm bằng chứng | services/incident-analyzer | Chạy; chỉ thông báo |
| Đo hiệu năng | tests/perf_overhead.py, opa_pdp_latency.py, perf_generate_crosscloud.sh | Có script; chưa có số overhead đầu-cuối |
| Môi trường trên VM thu dữ liệu | ml-venv (Python cho ml/), terraform và aws CLI (/snap/bin) | Sẵn sàng |
| Thư mục cũ | services/bola-detector/ | Chưa đọc nội dung; cần đánh dấu legacy |

### 10.2 Dữ liệu

| Đợt | Thư mục | Giờ hợp lệ | Dùng được? |
|---|---|---|---|
| Thu đầu 12–18/10 | results/phaseb | 51,3 | Không (lỗi đường tắt entity); giữ làm bằng chứng |
| Thu thử 28–29/10 | results/final | 7,83 | Chỉ kiểm quy trình |
| Thu thật c0001 | results/real | 6,167 | Vận hành sạch nhưng thiết kế cũ bị pha loãng; không dùng đánh giá |
| Thu thật c0002 | (không có file) | 0 (gap) | Không |
| Cổng 2 giờ | results/gate2 đến gate5, c4-gate2, gate2-replay | — | Chỉ kiểm pipeline |

## 11. Việc định làm tiếp

| # | Việc | Điều kiện / tiêu chí | Ước tính |
|---|---|---|---|
| 1 | terraform plan, gửi danh sách tài nguyên và chi phí, chờ đồng ý rồi apply | Đặt admin_ip thành IP của bạn | Vài giờ [SUY LUẬN] |
| 2 | Cấu hình phía AWS: WireGuard, K3s, SPIRE, Istio, OPA, BFF, crAPI, PLG; kiểm tra sức khỏe | scripts/health-check.sh FAIL=0, tunnel hai cụm hoạt động | 1–3 ngày [SUY LUẬN] |
| 3 | Commit thay đổi mã, đóng băng lại ở round mới | sha256sum -c khớp cả 4 file | 0,5 ngày |
| 4 | Thu thử 2–3 giờ, dựng bảng v2, đo lại | Cửa sổ benign của tài khoản tấn công ≥50%; không khóa tài khoản; AUC n_obj_new mức người dùng >0,7 (tiêu chí đề xuất, chốt trước khi xem số) | 1 ngày |
| 5 | Thu chính thức 150 giờ | Khúc valid, aborted <20%, đủ ≥100 lượt BOLA | Khoảng 7 ngày liên tục |
| 6 | Phân tích: features_v2, evaluate, SHAP, đo overhead, đo cross-cloud | Theo tiêu chí đề cương | GD4: tuần 4 tháng 11 – tuần 3 tháng 12 |
| 7 | Shadow mode với mô hình A+B, nối cảnh báo, viết báo cáo, demo | Đo false positive thực tế | GD5: tuần 4 tháng 12 – 01/2027 |

Mốc đề cương: GD3 (sinh dữ liệu) đến tuần 3 tháng 11; GD4 từ tuần 4 tháng 11; kết thúc 01/01/2027. Để kịp, thu chính thức nên bắt đầu chậm nhất khoảng 10/11 và xong khoảng 17/11.

## 12. Quyết định và đầu vào cần có

| Việc | Ai | Ghi chú |
|---|---|---|
| Đồng ý terraform apply sau khi xem plan và chi phí | Bạn | Bước tính tiền |
| Đồng ý thay đổi N2 | Giảng viên | Đổi cách sinh dữ liệu sau khi thấy dữ liệu |
| Chấp nhận kết quả âm của nhóm B nếu xảy ra | Giảng viên | Luận điểm trung tâm của đề tài |
| Tiêu chí đạt của thu thử | Bạn và giảng viên | Chốt trước khi xem số |
| Cách chia commit | Bạn | Đề xuất 2 commit |
