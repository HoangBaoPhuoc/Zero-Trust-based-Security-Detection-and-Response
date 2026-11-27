# Bộ dữ liệu campaign v8: thu một lần, dùng cho nhiều hướng phân tích

> **Trạng thái log trên cluster (19/11):** đang bật SPIRE và istio-system trong promtail và sự kiện đăng nhập Keycloak. Câu lệnh Postgres (crAPI, Keycloak),
> thao tác MongoDB, log OpenLDAP (`identity-directory`) và Gatekeeper CHƯA bật. Bật toàn bộ bằng `bash scripts/logging_v8_apply.sh --yes` (không có `--yes` chỉ xem trước),
> hoàn tác bằng `scripts/logging_v8_revert.sh`. Không có workload mới nào được cài. Sau khi thu, `python3 ml/dataset_readiness.py --campaign <thư mục>` cho biết
> hướng nghiên cứu nào đủ trường để train (READY) và hướng nào còn thiếu gì.


Mục tiêu: dù sau này đổi trục kể chuyện của đề tài, các trường cần thiết đã nằm sẵn trong cùng một lần thu.
Cái không được ghi lúc thu thì không lấy lại được; vì vậy tài liệu này liệt kê chính xác cái gì được ghi và chưa ghi.

## Sửa so với v7 (và vì sao)

| Vấn đề ở v7 | Sửa ở v8 | File |
|---|---|---|
| Mọi chunk bị loại vì runtime check không nhận `object_authz_v6*.rego` (nguồn nằm ở `v6/opa/`) | Nhận đúng tập policy mỗi cluster (AWS: `object_authz_v6.rego`; OpenStack: `object_authz_v6_crosscloud.rego`), lưu thân policy đang chạy | `tests/collection_runtime_v8.py` |
| Scrub xóa mọi khóa token nên OPA log mất danh tính user (v5/v7: 0 request gán được), phải xuất lại từ Loki sau | Giữ danh tính ngay lúc thu: stub JWT không chữ ký (`alg none`, chỉ `preferred_username`) ở `x-access-token`. Không lưu credential thật | `tests/campaign_chunks_v8.py` |
| Chỉ 3 stream (envoy, opa, bff) | Thêm 6 stream phụ, best-effort, không làm chunk invalid | `tests/campaign_chunks_v8.py` |
| Không biết trường nào thật sự có | `inventory.json` mỗi chunk; chunk có định danh OPA < 80% request đã gửi bị loại | `ml/dataset_inventory.py` |
| Chỉ có tấn công BOLA | Thêm probe BFLA và lateral movement, lịch cố định, sổ riêng | `tests/campaign_probes_v8.py` |
| Log SPIRE và istio-system (istiod, ingress gateway) không được đưa vào Loki: promtail chỉ lấy namespace `crapi\|identity\|plg-stack` | Thêm `spire` và `istio-system` vào promtail (cả hai cloud, 19/11). Vị trí đọc nằm trên hostPath nên restart không mất log | `k8s/plg-stack/promtail-daemonset.yaml` |
| Sự kiện Keycloak (đăng nhập, refresh, lỗi) gần như không có: realm đã bật events nhưng mức log của sự kiện thành công là `debug` | `KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL=info` trên deployment `keycloak` (OpenStack, 19/11). Launcher kiểm tra bằng một lần đăng nhập thật phải thấy `type=LOGIN` trong Loki | deployment trên cluster, `scripts/launch_campaign_v8.sh` |
| Không có log câu lệnh Postgres (`log_statement=none`) | Bật `log_statement=all`, `log_connections`, `log_disconnections` và `log_line_prefix='%m [%p] %u@%d %a '` cho `postgresdb-0` (crAPI, OpenStack) bằng `ALTER SYSTEM` + reload. Bộ xuất giữ id đối tượng và che giá trị nhạy cảm theo từng kết nối (`PgRedactor`) | DB trên cluster, `tests/campaign_chunks_v8.py` |
| Sự kiện Kubernetes chỉ sống ~1 giờ nên không có trong chunk | Bộ thu định kỳ chỉ-đọc cho cả hai cluster | `tests/k8s_events_v8.py` |
| Port-forward ingress treo 30 phút làm chết runner | Watchdog khởi động lại đúng tiến trình `kubectl` cho 18444:8443 | `scripts/pf_watchdog_v8.sh` |
| Đĩa gần đầy | Chặn ở launcher (MIN_DISK_GB) và trong lúc thu (chờ theo ngân sách outage thay vì ghi đầy) | launcher, chunks |

BOLA (132 lượt: 72 burst, 36 slow, 24 interleave) và nền (load, n1, n2, n3) giữ nguyên từ v7 (`campaign_plan_v7.py`, `campaign_adapter_v7.py`).

## Nội dung mỗi chunk (`bg/raw/cNNNN-campaign-v7/`; hậu tố `-campaign-v7` giữ nguyên để lệnh resume nhận ra thư mục)

| Tệp | Nội dung | Phục vụ câu hỏi |
|---|---|---|
| `envoy.jsonl.gz` | Envoy access log: `trace_id`, `svid`, `response_code`, `response_time`, `upstream_service_time`, `path`, `method`, nhãn `cloud`/`pod`/`direction` | độ phủ định danh (Envoy 0%), chuỗi hop, độ trễ, SPIFFE |
| `opa.jsonl.gz` | OPA decision log đầy đủ: `input` (header gồm `x-request-id`, `x-forwarded-client-cert`, `x-device-*`, `x-object-authz`), `result` (boolean), `object_authz_v6` (kind, verdict, shadow_deny), `metrics.timer_*`, `decision_id`, `x-access-token` (stub danh tính) | BOLA ML, độ phủ định danh (OPA ~98-100%), ma trận "PDP chặn gì", độ trễ PDP |
| `bff.jsonl.gz` | BFF audit: `username`, `event`, `roles`, `request_id`, device/stepup | RBAC/BFLA, độ phủ định danh (BFF vài %) |
| `extra/k8s_pods` | Log ứng dụng, Keycloak (kể cả sự kiện LOGIN/REFRESH/lỗi), SPIRE server/agent, istiod, ingress gateway, mailhog, ... (trừ pod OPA, trùng `opa.jsonl.gz`); đã redact JWT/cookie/password | sự kiện đăng nhập, cấp danh tính workload, trạng thái mesh |
| `extra/posture`, `healthcheck`, `system`, `waf`, `incident` | posture agent, health check, log hệ thống, WAF (nếu có dòng), incident-analyzer | device posture, đối chứng chữ ký WAF |
| `inventory.json` | từ điển trường, tỉ lệ có user theo nguồn, số hop trên mỗi request, trường bằng chứng PDP | kiểm tra dữ liệu, bảng E1 |
| `export-audit*.json`, `proxy-lines-dropped.json` | số dòng, băm, dòng nhiễu bị bỏ | tính toàn vẹn |
| `../cNNNN-campaign-v7/runtime-before/after.json`, `policies/` | băm + thân policy đang chạy, kiểm kê pod/node | phiên bản policy, tái lập |

Ngoài chunk: `background.jsonl` (sổ request nền kèm `actor`, `scenario`, `request_id`, `http_code`), `adapter/requests.jsonl`
và `adapter/episodes.jsonl` (từng lượt BOLA, nhãn, kết quả), `exec/executor-ledger.jsonl` (lượt tấn công, QA, thời điểm),
`probes/probes.jsonl` (BFLA, lateral: mã HTTP quan sát, thời điểm).

## Câu hỏi nghiên cứu và nguồn dữ liệu

| Hướng | Dùng gì |
|---|---|
| E1 độ phủ định danh theo nguồn | `inventory.json` (`identity_share_of_sent_requests`) |
| E2 chuỗi bằng chứng user -> workload -> object -> verdict | nối theo `x-request-id` / `trace_id` / `request_id`; `svid`, `source_principal`, `destination_principal`, `object_authz_v6` |
| E3 phát lại offline "nếu PDP chặn ở lúc cảnh báo" | thời điểm từng request của lượt BOLA (adapter) + độ trễ phát hiện |
| Ma trận "loại tấn công x ai chặn" | `probes.jsonl` + OPA verdict của BFLA/lateral; BOLA: `result` = true cho cả chủ xe và kẻ tấn công |
| ML trên log ủy quyền vs luật ngưỡng | `opa.jsonl.gz` + nhãn từ executor ledger / adapter |
| Biến thể chưa thấy, shortcut | `variant_group` (burst/slow/interleave) + chia thời gian của `campaign_plan_v7` |
| Độ trễ (<= 20 ms p99) | `response_time`, `upstream_service_time` (Envoy), `metrics.timer_*` (OPA) |

## Chưa có, và vì sao

- Thử giả header (`x-user-id` giả) để kiểm tra log không giả mạo: chưa có kịch bản; phải thêm trước khi freeze nếu muốn.
- Prometheus: chỉ scrape Loki và chính nó, không có số liệu Istio/OPA; độ trễ lấy từ log.
- Lateral movement nâng cao (workload bị chiếm nhưng gọi trong cặp được phép): không có kịch bản.
- Postgres: chỉ DB crAPI (`postgresdb-0`) được ghi câu lệnh. `keycloak-db` KHÔNG ghi câu lệnh (chứa credential người dùng); MongoDB (community) chưa ghi lệnh. Loki (trong lab) vẫn giữ dòng log thô của Postgres; chỉ bộ dữ liệu xuất ra mới được che. Bộ che chỉ đảm bảo theo luật đã test, hãy rà một mẫu trước khi chia sẻ dữ liệu.
- Network flow L3/L4 và log mức tiến trình: không cài. Hubble đòi thay CNI sang Cilium (không phải thêm log); Falco cần daemonset eBPF đặc quyền trên cụm đang sát đĩa và các tấn công của đề tài đều ở tầng API. Log truy cập L7 của Istio đã cho luồng giữa các workload.
- Kịch bản `crapi_cert_revocation.sh` (thu hồi chứng chỉ) cố ý KHÔNG đưa vào probe: lab chỉ có một chứng chỉ thiết bị dùng chung cho toàn bộ lưu lượng, thu hồi sẽ làm hỏng cả đợt thu. Brute force có thể khóa các tài khoản `victim*`.
- Keycloak: sự kiện admin và sự kiện lưu DB không được xuất; chỉ có dòng log của listener `jboss-logging`.
- Probe BFLA/lateral chưa được chạy thử trên cluster thật (chỉ có test với runner giả); kịch bản gốc dùng tài khoản `testuser01`
  và `kubectl exec` vào pod `crapi-community` / `crapi-web`.
- Ownership trong PDP là do BFF học từ phản hồi của chính chủ (kiến thức tầng ứng dụng); khai báo công khai.
- Lab ~12 người dùng, một chứng chỉ thiết bị: các trường device/UA/IP gần như hằng số.

## Thay đổi trên cluster ngày 19/11 và cách hoàn tác

Sao lưu trước khi đổi: `v8/backup-logcoverage-20261119/` (ConfigMap `promtail-config` của hai cluster, deployment `keycloak`).
- Promtail: `kubectl --context <ctx> -n plg-stack apply -f v8/backup-logcoverage-20261119/promtail-config-<ctx>.yaml` rồi `rollout restart ds/promtail`.
- Keycloak: `kubectl --context ctx-openstack -n identity set env deploy/keycloak KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL-`.
- Postgres: `kubectl --context ctx-openstack -n crapi exec postgresdb-0 -- sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "ALTER SYSTEM RESET log_statement" -c "ALTER SYSTEM RESET log_connections" -c "ALTER SYSTEM RESET log_disconnections" -c "ALTER SYSTEM RESET log_line_prefix" -c "SELECT pg_reload_conf()"'` (giá trị cũ: `v8/backup-logcoverage-20261119/postgres-crapi-before.txt`).
Khóa ký Keycloak không đổi sau khi khởi động lại (hai `kid` đều có trong dữ liệu JWKS của OPA ở cả hai cloud).
Các thay đổi này không nằm trong snapshot runtime của freeze (snapshot chỉ băm policy OPA, deployment/image trong `crapi`, cấu hình mesh).
