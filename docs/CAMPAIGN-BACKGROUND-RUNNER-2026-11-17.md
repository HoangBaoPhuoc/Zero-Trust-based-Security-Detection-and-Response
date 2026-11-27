# Bộ nền và sổ chunk v5 — 17/11/2026

Chỉ tạo mã và kiểm thử offline. Chưa chạy smoke, chưa thu dữ liệu, chưa đạt 150 giờ.
Lần cập nhật resilience chỉ sửa 5 file của runner được giao; không sửa policy,
image, cluster, ML, adapter tấn công hoặc manifest hash.

## Chạy

Từ gốc repo, xem kế hoạch (không tạo output, không đăng nhập/gọi mạng):

```bash
python3 tests/campaign_background_v5.py run --out results/campaign-bg-20261117T120000Z --dry-run
```

Mặc định 168 giờ chia 28 chunk × 6 giờ. `--chunk-hours 8` chia 21 chunk × 8 giờ;
runner cân bằng để không để lại đoạn cuối dưới 6 giờ. Các tham số khác: `--seed`,
`--config PATH`. Chỉ chạy lệnh bỏ `--dry-run` khi chiến dịch thật đã được cho phép.
Đặt tên output có timestamp mới; output tồn tại bị từ chối. Khóa flock riêng
`/tmp/ztlab-campaign-bg.lock` giữ tới khi nền dừng và các worker kết thúc.

Cấu hình JSON ghi đè các khóa `base`, `resolve`, `ca`, `cert`, `key`, `user_agent`,
`loki`. Mặc định Gateway `https://crapi.ztlab.local:18444`, resolve loopback,
cert compliant dưới `deploy/vendor/device-ca`, Loki `http://localhost:13100`.
Đọc biến môi trường BFF_URL, CRAPI_RESOLVE, CRAPI_CA_CERT, CRAPI_CLIENT_CERT,
CRAPI_CLIENT_KEY, LOKI_URL. Mật khẩu chỉ từ CRAPI_PILOT_PASSWORD, mặc định fixture
lab; không truyền mật khẩu qua CLI hoặc lưu trong output. Cookie jar riêng nằm
trong thư mục tạm 0700, jar 0600, xóa khi kết thúc bình thường. Không chạy preflight
phát hành cert, không tự gia hạn cert hoặc sửa deployment.

## Lịch và phối hợp adapter

12 worker riêng cho victim01…victim12; mỗi worker ngủ ngẫu nhiên 8–12 giây sau
mỗi bước. `load`: dashboard, recent posts và bài công khai. `n1_hard_benign`:
tạo bài của chính mình, đọc lại ID lấy từ response tạo, đọc vị trí xe chỉ từ
own-list hiện tại. `n2_noise`: biến thể client_retry định trước, 3–5 lần đọc
cùng bài công khai, giãn 0,5–2 giây. Không giả lập các biến thể N2 khác, không
role mismatch, cookie expiry hay posture degradation. Có burst và request bổ sung,
nên không coi 360 request/giờ/actor là số đo thực tế.

Own-list chạy ở setup rồi hẹn lại sau 2400–3000 giây ngẫu nhiên theo deadline
cuốn; tránh cách chọn một offset độc lập trong mỗi giờ vốn cho phép khoảng cách
xấp xỉ hai giờ. Dry-run in ba khoảng mẫu mỗi actor; lịch thực tế phụ thuộc các
lựa chọn ngẫu nhiên khi chạy và thời lượng HTTP. Ledger là bằng chứng lịch thực.

Đăng nhập dùng trực tiếp PairSessionClient.login; kiểm ordinary role bằng
thesis_collection_v5.verify_login. Không khởi tạo/import Client của matched_bola_v2,
không gọi ensure_isolation. Các module xác minh cũ có import phụ thuộc gián tiếp,
nhưng không dùng request/isolation của chúng. Login được hẹn mỗi 600 giây tính từ
bắt đầu setup; kiểm budget 720 giây trước bước kế để chừa thời gian cho login
và audit. Request ghi session_setup_started; QA từ chối tuổi phiên >900 giây.
Các request background không mở pha measurement.

**Để bảo vệ cửa sổ đo của adapter chạy đồng thời**, truyền `measurement_windows`
trong config, danh sách `{ "actor": "victim01", "start": <epoch>, "end": <epoch> }`.
Đây là cửa sổ feature thực sự cần tránh, không tự suy ra từ toàn đơn vị tấn công
30 phút. Login chỉ bắt đầu nếu không giao cửa sổ của cùng actor trong 480 giây
kế tiếp (180 giây setup + 300 giây washout). Nếu không có slot an toàn trước
budget, worker tạm dừng và chunk vẫn phải qua QA, không tự đăng nhập trong cửa sổ đo. Cần thống nhất
lịch này với adapter trước chạy chiến dịch chung; thiếu danh sách thì runner chỉ
biết cửa sổ đo của chính nó (không có), **không bảo đảm tránh cửa sổ adapter**.
Cửa sổ liên tục quá dài có thể không tương thích yêu cầu relogin ≤15 phút;
worker tạm dừng thay vì âm thầm nới budget. Chưa kiểm tích hợp live với adapter.

Community setup vẫn chỉ cho phép ba lần tổng cộng khi 401, nghỉ 5 giây.
Sau setup, request 401/lỗi transport vẫn được ghi nhận và chấm QA theo luật cũ.
Worker lỗi tạm thời được khởi tạo lại setup (phiên mới, own-list, community),
tối đa ba lần liên tiếp, lùi 5/10/20 giây; không phát lại POST đã lỗi. Một bước
thành công kết thúc chuỗi lỗi này. Hết ba lần hoặc lỗi không tạm thời (schema,
role/ownership, không có slot login), worker chờ tới chunk mới. Worker khác vẫn
chạy. Tái kích hoạt đầu chunk được ghi restart attempt=0, reason=next_chunk_after_pause;
worker khỏe không bị reset theo ranh giới chunk. Chưa kiểm tải live khi nhiều actor
cùng phải relogin.

## Output và QA

- `background.jsonl`: request ID ngẫu nhiên, actor, method/path, start/end, HTTP,
  scenario, phase, session_setup_started, verified_label='benign'. Không lưu body.
  Login redirect và truy vấn Loki xác minh role không nằm trong bộ đếm API này.
- `cNNNN-campaign-v5/runtime-before.json`, `runtime-after.json`: CLI
  collection_runtime.py --out và --compare; chỉ đọc cluster.
- `raw/cNNNN-campaign-v5/`: export khoảng [t_start−180, t_end), sau chờ 15 giây;
  ba stream gzip và export-audit.json dùng loki_export_verified.export.
- `chunks.jsonl`: append + flush/fsync từng dòng, không sửa dòng cũ.
- `cNNNN-campaign-v5/summary.json`: tổng lũy kế tại mỗi chunk, bất biến.
- `chunks-summary.json`: ghi một lần khi kết thúc, gồm stop_reason và chuỗi invalid.
- `restarts.jsonl`: actor, epoch time, loại lỗi, attempt, chunk_id, backoff_seconds;
  chỉ lưu loại exception, không lưu exception message/command output có thể chứa secret.
- `outages.jsonl`: start/retry/recovered/expired, service, thời điểm, backoff và duration.
- `heartbeat.json`: trạng thái vận hành cập nhật atomic mỗi 30 giây, kể cả trong
  retry/snapshot/export; time, current_chunk, requests_last_hour, requests_per_hour,
  workers_alive, workers, last_error và stopping/fatal_reason.
- `cNNNN-campaign-v5/chunk-start.json`: checkpoint bất biến, fsync trước các thao tác
  của chunk; chunk_id, t_start, planned_end, phục vụ khôi phục sau SIGKILL.

Ví dụ dòng tối thiểu (runner có thêm coverage, requests, requests_per_hour):

```json
{"chunk_id":"c0001-campaign-v5","t_start":1795000000.0,"t_end":1795021600.0,"status":"valid","scenario_mix":["load","n1_hard_benign","n2_noise"]}
```

Valid cần export passed, snapshot khớp, nền không dừng, mỗi actor có đủ ba
scenario, own-list thành công với gap ≤1 giờ, khoảng trống API ≤300 giây kể cả
hai đầu chunk, tuổi phiên đã biết ≤900 giây, coverage Envoy và OPA ≥0,95.
Đối chiếu **ID duy nhất của request đã gửi**, dùng Envoy trace_id và
OPA input.attributes.request.http.headers.x-request-id; duplicate hop hoặc log
của adapter không tăng coverage. Request thiếu log hoặc schema khác fail closed.
Dòng lỗi có status='invalid' và reason; **tiếp tục chunk kế**, không cộng giờ lỗi.
Chỉ dừng theo điều kiện vận hành: ba chunk invalid liên tiếp, một dịch vụ không
truy cập được liên tục tới giới hạn 1800 giây, hoặc SIGINT/SIGTERM. Chunk valid
xóa chuỗi invalid. Lỗi filesystem/config không thể ghi bằng chứng vẫn có thể
kết thúc tiến trình; không tự chứng nhận dữ liệu khi không ghi được sổ.

Giữ nguyên QA cũ: gap ≤300 giây kiểm **từng actor** (chặt hơn gap toàn cục),
own-list ≤3600 giây/actor, session ≤900 giây và coverage ≥0,95. Một 401 ngoài
setup hoặc HTTP=0 vẫn khiến chunk invalid dù worker đã phục hồi. Restart tự nó
không miễn QA; lỗi đã ghi không bị xóa để đạt ngưỡng.

requests_per_hour là số API request theo bucket một giờ kể từ t_start, bucket
cuối có thể không đủ giờ. Summary import confirmation_executor.background_hours
để tính hợp khoảng valid, không cộng trùng; không tính thời gian snapshot sau/export
nằm giữa các khoảng chunk. Snapshot trước nằm trong khoảng chunk và có thể làm
chunk đầu thiếu nền nếu setup bị gián đoạn quá lâu. Vì thế thời gian chạy tường thực tế dài hơn --hours.

Cookie/token/authorization/password/session/JWT được loại khỏi log JSON **trong
bộ nhớ trước khi exporter ghi**, kể cả trường lồng nhau. Log không phải JSON gây
invalid thay vì ghi opaque text. Hash trong export-audit là hash của bản đã lọc.
Các export này không phải raw bytes nguyên bản và không giữ cookie/SID để parser
cũ dựng identity; downstream cần phối hợp mapping request ID→actor từ ledger ở
lớp QA riêng, không đưa metadata nhãn vào feature. Chưa kiểm tương thích pipeline
ML cuối; không tuyên bố output dùng được ngay để huấn luyện bằng parser cũ.

## Outage, heartbeat và khôi phục

Retry chỉ áp dụng lỗi không truy cập được (timeout, kết nối, HTTP gateway
502/503/504, Loki query/export chưa sẵn sàng). Lỗi policy/schema là invalid,
không giả thành outage. Backoff 5/10/20/40/60 giây rồi giữ tối đa 60 giây,
chung ngân sách 1800 giây theo monotonic clock cho từng dịch vụ. Thời gian RPC
thất bại đầu tiên cũng tính vào ngân sách. Thành công của dịch vụ khác không
xóa timer này. Các lần export/snapshot dùng đường dẫn attempt mới; export lỗi
được giữ lại, bản thành công chuyển thành raw/cNNNN-campaign-v5. Mọi ngưỡng
coverage và runtime vẫn được kiểm sau phục hồi.

Khi BFF rớt, worker probe dashboard bằng phiên hiện tại và ghi probe vào ledger;
chỉ khi đường truyền trở lại mới khởi động lại setup. HTTP 401 trên probe setup
chỉ chứng minh đường truyền đã trả lời, không thay bước verify_login. Loki lỗi
khi xác minh login có timer riêng với probe readiness. Heartbeat có thread riêng
chạy từ trước snapshot đầu. Khi dừng, các thao tác đang chờ mạng vẫn có timeout
hữu hạn (curl 35 giây, snapshot subprocess 180 giây); export kiểm stop giữa các
query. Không bảo đảm dừng ngay tức thì trong một RPC đang chạy.

Xem trạng thái bằng một lệnh (chỉ đọc file):

```bash
python3 -m json.tool results/campaign-bg-20261117T120000Z/heartbeat.json
```

Tiếp tục sau tiến trình chết, luôn dùng output mới nằm ngoài thư mục cũ:

```bash
python3 tests/campaign_background_v5.py run \
  --continue-from results/campaign-bg-20261117T120000Z \
  --out results/campaign-bg-20261118T120000Z --hours 144
```

`--hours` là ngân sách **đoạn chạy mới**, không tự suy ra giờ còn lại hoặc lùi
lịch tấn công. Không giữ lại cookie cũ. CLI đọc lại checkpoint khi đã nắm flock.
Chunk dở của output cũ được ghi invalid vào **chunks.jsonl của output mới**,
giữ cùng ID; chunk mới đánh số tiếp, không sửa byte nào ở output cũ. Giữ chuỗi
invalid qua các lần resume, kể cả resume liên tiếp khi chưa mở chunk mới.
Resume không tự vượt qua điều kiện ba invalid liên tiếp.

Checkpoint không tồn tại hoặc bị ghi dở: tạo dòng invalid có interval_unknown=true,
t_start=t_end=thời điểm khôi phục (placeholder, không phải khoảng quan sát).
Không suy diễn giờ bằng mtime. Dòng cuối JSONL chưa hoàn thành và chưa có newline
được coi là append dở, không dùng để cấp giờ valid; tên sổ được ghi trong
ignored_torn_tails. Dòng hỏng đã kết thúc newline hoặc hỏng ở giữa bị từ chối.
Không biến chunk chưa kết thúc thành valid, không sửa dòng đã ghi.

Ghép sổ để đưa cho confirmation_executor accept:

```bash
python3 tests/campaign_chunks_v5.py merge --out merged-chunks.jsonl \
  results/campaign-bg-20261117T120000Z/chunks.jsonl \
  results/campaign-bg-20261118T120000Z/chunks.jsonl
```

Merge kiểm trước khi tạo output: từ chối trùng chunk_id, timestamp không hữu hạn,
khoảng chồng nhau (kể cả invalid), hoặc output đã có. Khoảng tiếp giáp được phép.
Nếu resume nhiều lần, truyền mọi sổ của chuỗi. Output là JSONL đọc được bởi
`ml/confirmation_executor.py accept --chunks`; không chạy accept/ML trong lần giao
này. Summary của mỗi đoạn chỉ tính ledger của đoạn đó; summary merge tính cả các
sổ truyền vào, dùng hợp khoảng background_hours như trước.

Chưa kiểm phục hồi bằng SIGKILL/mất điện thật, đường hầm thật, tương tác adapter,
cert đủ hạn 168 giờ, HTTP schema live, dung lượng Loki hoặc chạy bảy ngày. Không
có dữ liệu thực hay chứng nhận 150 giờ từ các test mô phỏng.

## Kiểm thử

```bash
~/ml-venv/bin/python -m unittest discover -s tests -p 'test_campaign_background_v5.py'
~/ml-venv/bin/python -m unittest discover -s tests -p 'test_campaign_chunks_v5.py'
~/ml-venv/bin/python -m unittest discover -s tests -p 'test_*.py'
```

Test dùng clock/client/export/snapshot giả, gồm lịch 8 giờ cho đủ 12 actor, giới
hạn retry 401, slot relogin, gap/own-list/session QA, coverage chống duplicate,
chunk lỗi/valid và hợp khoảng chồng nhau. Không có smoke live trong lần giao này.
Smoke 3 actor/1 chunk ngắn chỉ được dùng API Background/Campaign trong một lần
đã có cho phép riêng; CLI production từ chối thời lượng dưới 6 giờ.

## Kết quả giao mã

Toàn suite sau cập nhật resilience: kết quả cuối được ghi bên dưới. Hai module
có thêm test cho restart/outage/heartbeat/resume/merge, giữ các test QA trước.
Có cảnh báo pandas/sklearn ở test ML hiện hữu; không sửa ML để xử lý cảnh báo.
Dry-run mặc định 168 giờ in 28 chunk, ba scenario và mẫu own-list cho đủ 12 actor.
Bốn module runner/test qua py_compile. Không gọi lab trong các kiểm tra này.

Năm file được sửa trong lần resilience:

- tests/campaign_background_v5.py
- tests/campaign_chunks_v5.py
- tests/test_campaign_background_v5.py
- tests/test_campaign_chunks_v5.py
- docs/CAMPAIGN-BACKGROUND-RUNNER-2026-11-17.md

File tham chiếu đã đọc toàn bộ hoặc phần liên quan:

- docs/CODEX-TASK-BACKGROUND-RUNNER-2026-11-17.md
- docs/CODEX-TASK-RESILIENCE-2026-11-17.md
- docs/BOLA-VERIFICATION-V5-2026-11-17.md
- docs/THESIS-COLLECTION-V5.example.json
- tests/pair_session_collector.py
- tests/collection_runtime.py
- tests/thesis_collection_v5.py
- tests/thesis_collection_v4.py
- tests/matched_bola_v2.py
- tests/verified_bola_collector.py
- tests/crapi_load_n1.sh
- tests/crapi_noise_n2.sh
- tests/lib/crapi_common.sh
- tests/collection_quality.py
- tests/test_b_research_v3.py
- tests/test_confirmation_executor.py
- ml/confirmation_executor.py
- ml/loki_export_verified.py
- ml/features_v2.py

Đã kiểm cây thư mục để tìm AGENTS.md; không có hướng dẫn AGENTS trong repo
này hoặc các thư mục cha của repo. Các thay đổi tồn tại từ trước được giữ nguyên.

Manifest `docs/FREEZE-B-AUTHZ-V2-DRAFT-20261117T0905Z.sha256` đang liệt kê
5 file này. Sửa theo giao việc resilience làm hash draft cũ không còn khớp;
không sửa manifest hoặc tự freeze lại trong nhiệm vụ này. Cần freeze bản mã
cuối trước khi dùng hash để chứng nhận chiến dịch thật.

### Kiểm chứng cuối lần resilience

- Toàn suite: **281 tests, OK** (lệnh unittest discover như trên).
- Hai module runner: **39 tests**, gồm 12 test trước và **27 test mới**.
- Đã kiểm: invalid→valid vẫn chạy; ba invalid liên tiếp dừng; valid reset streak;
  restart có fresh login và giới hạn 3 lần/backoff; worker tạm dừng được kích hoạt
  ở chunk sau; outage ngắn phục hồi, tới 1800 giây dừng, kể cả thời gian RPC thất
  bại; heartbeat 30 giây, đếm request/worker; signal; resume giữ source nguyên byte,
  số thứ tự và invalid streak; checkpoint/append dở; merge CLI và từ chối overlap,
  duplicate, output cũ. Các ngưỡng QA cũ vẫn có test.
- CLI dry-run mặc định: 168 giờ, 28 chunk × 6 giờ, đủ 12 actor; không tạo output.
- Bốn module Python qua py_compile. Chỉ năm file liệt kê ở trên được sửa cho
  nhiệm vụ; không sửa manifest draft. Không chạy live/smoke, không deploy.

## Xuất log: hai lỗi live đã sửa (Claude, 17/11/2026, trước đợt thu)
Chunk thử 12 actor (25 phút, Loki thật) trượt coverage Envoy (85%, OPA 99%). Hai nguyên nhân, đo bằng Loki thật:
1. Luồng `envoy-access` chứa dòng không phải JSON do sidecar Istio ghi (xdsproxy, banner khởi động, khối YAML cấu hình của pod CronJob
   `opa-jwks-fetcher`/`posture-agent`). Bản fail-closed đánh `invalid` mọi chunk. Nay: bỏ có đếm (chỉ lưu số đếm và hash vào
   `proxy-lines-dropped.json`) các dòng đó, theo nguồn pod CronJob hoặc mẫu `<thời gian>\t<mức>\t...`, chỉ trong `envoy-access`; mọi dòng không phải JSON khác,
   hoặc ở luồng khác, vẫn làm export thất bại.
2. Bước bỏ dòng nhiễu đặt **trước** bước đếm trang của `loki_export_verified.interval` làm trang đầy (400 dòng) trông như chưa đầy nên không được chia nhỏ và mất dòng phía sau.
   Nay bước bỏ nằm **sau** bước đếm (bao `exporter.interval`). Test hồi quy `test_dropping_noise_must_not_hide_a_saturated_page` (đã kiểm: với thứ tự cũ cho 300/900).
Kiểm lại trên đúng cửa sổ log đã trượt: request thiếu từ 239/1621 (14,7%) xuống 14/1621 (0,9%), coverage Envoy 99,1%.
Chưa kiểm: một chunk 6 giờ đầy đủ; chunk đầu tiên của đợt thu thật là phép kiểm đó.
