# Kiểm chứng pilot và sửa phiên ngày 16/11/2026

## Bằng chứng mới nhất

Pilot `results/verified-bola-after-stop-20261116b` kết thúc thành công lúc
06:04 UTC ngày 16/11. Có 24 episode, 96 request measurement, 48 benign và 48
BOLA thành công trong challenge vehicle owner-only. Mỗi actor có 12 request
mỗi nhãn. Coverage HTTP+OPA là 100% cho cả hai nhãn và mọi episode. Export,
replay response, snapshot policy/image và chuẩn bị HTTP controls đã thành công.
Đây là development pilot, không phải kiểm chứng hiệu quả mô hình độc lập.

Audit B ban đầu có 1/12 cặp khác phân bố, ở known-object/slow/victim04.
`ml/audit_pilot_timing.py` đã tái tính toàn bộ B_CORE, khớp bảng gốc. Sau đó
thực hiện counterfactual riêng: ghép chính xác entity/request/method/path và
neo OPA về timestamp HTTP khi chênh không quá 5 giây. Cả 2.190 OPA event ghép
được; chỉ hai cửa sổ eligible thay đổi; số cặp khác biệt giảm về 0/12.

Request benign đầu tiên của cặp này bắt đầu ở epoch 1794801538.8180535.
HTTP nằm ngay trước mốc 1794801540, còn hop BFF→identity nằm sau mốc đó.
Vì vậy một cửa sổ chỉ thấy hai hop, cửa sổ kế có tỷ lệ cross-cloud bị lệch.
Khác biệt B quan sát được trong pilot này có thể giải thích bằng ranh giới
timestamp, chưa có bằng chứng ngữ cảnh B bổ sung khả năng phân biệt BOLA.

Kết quả: `results/pilot-timing-audit-20261116/audit.json`.
Không sửa dữ liệu gốc, không train model, không gọi phép neo thời gian này là
pipeline online. Online cần deadline quan sát thống nhất cho A và B, đồng
thời kiểm tra thời điểm log thực sự sẵn có. Không suy rộng 0/12 thành kết luận
B vô ích với mọi workflow hay mọi kiểu tấn công.

## Sửa quản lý phiên

Collector cũ đã có keepalive và chạy qua pilot. Bản mới tách riêng tại
`tests/pair_session_collector.py`, giữ toàn bộ file/hash của bản cũ:

- Mỗi cặp đăng nhập mới đúng actor, kiểm tra dashboard trong setup, chờ 360s.
- Hai lượt benign/attack dùng cùng phiên; không phát keepalive theo actor idle.
- Không đọc trực tiếp location trong setup, bảo toàn first-read.
- Tính upper bound cho cả cặp với 35s timeout mỗi request. Cặp vượt budget
  1.500s bị chặn trước traffic; hết budget giữa cặp thì dừng, không đăng nhập lại.
- 401/response không đúng vẫn đi qua cơ chế lưu evidence và fail của collector.
- Cookie/credential không được ghi vào ledger hoặc báo cáo.

Đã đọc Keycloak live: access token 300s, SSO idle 1.800s, SSO max 36.000s,
client idle/max ở realm bằng 0, crapi-bff không có override ngắn hơn.
`tests/pair_session_runtime.py` kiểm tra lại trước mỗi lần thu; không thay đổi
policy, TTL hoặc deployment. Phiên BFF source có max age 21.600s, lớn hơn
budget mỗi cặp. Runtime policy/image vẫn được đối chiếu trước/sau.

59 kiểm thử liên quan đã đạt: 36 collection, 16 matched collector, 7 kiểm thử
session/timing mới. Kiểm thử mới có đồng hồ mô phỏng khoảng nghỉ 37 phút,
toàn bộ lịch 24 episode với 12 lần login, fail login, fail budget và exact-join.
Đây chưa thay cho bằng chứng live của phiên bản mới.

## Đợt live mới

Lượt `pair-session-pilot-20261116` khởi động lúc 10:03 UTC và dừng ở warmup
lúc 10:04:22 UTC, chưa có measurement: own-list/dashboard 200, community 401.
Log community ghi `FindAuthorByEmail ... write: broken pipe` và tiếp theo
`sql: no rows in result set`. Đây là lỗi endpoint nền, chưa có bằng chứng do
SSO hay code pair login. Không bỏ qua lỗi hoặc nối tiếp lượt thu đó.

Kiểm tra mới bằng phiên đăng nhập mới cho cả bốn actor: community đều 200,
mỗi response có 10 posts; không thay policy/deployment/database.
Đã khởi động lượt riêng tmux `pair-session-pilot-20261116b`.
Output hiện tại: `results/pair-session-pilot-20261116b`.
Entry point: `scripts/run_pair_session_pilot.sh`.
Freeze mới: `docs/PAIR-SESSION-PILOT-2026-11-16.sha256`.

Job tự preflight, warmup, thu 24 episode, đối chiếu runtime, export, replay,
tạo feature/HTTP controls và timing audit. Dự kiến khoảng 5 giờ cộng export;
timeout collector 6 giờ. Mọi giai đoạn lỗi đều dừng. Xem `stages.log`,
`traffic/failure.json`, `pilot.log`, `traffic/session-events.jsonl`.
Job không tự train hoặc khởi động campaign 150 giờ.

## Việc tiếp theo sau pilot

1. Kiểm tra live session mới qua đủ 12 cặp và evidence/export/trace hợp lệ.
2. Với B gốc, ghi nhận giới hạn quan sát trong workflow location này; không
   tăng giờ thu cùng một kịch bản để tìm một cải thiện chưa có cơ sở.
3. Kiểm tra nguồn quyền object có trước request, không lấy owner map của bộ
   tạo nhãn làm feature. Nếu quyền đầy đủ thì bắt buộc thêm baseline luật;
   workload identity riêng lẻ không chứng minh quyền của user trên object.
4. Chốt pilot khả thi cho workflow/ngữ cảnh mới trên development; không đổi
   policy chỉ để ép tấn công thành công. Nếu không có tín hiệu độc lập, báo
   giảng viên và điều chỉnh giả thuyết trước campaign chính.
5. Khi thiết kế khả thi: collector nền hỗn hợp cùng actor/workflow, history
   >=2h cho A_strong, nhãn attack-origin tách exploit-outcome, split thời gian
   theo pair/block có buffer, giữ test độc lập. Khóa feature/model/ngưỡng và
   cách tính >=150h nền hợp lệ, >=100 lượt độc lập trước khi thu chính.

Tài liệu cơ sở: Keycloak Server Administration (session/token timeouts),
OWASP API1:2023 BOLA, Arp et al. USENIX Security 2022 và TESSERACT 2019.

## Cập nhật đã kiểm trực tiếp sau khi pilot kết thúc — 15:14 UTC

Lượt `pair-session-pilot-20261116b` đã hoàn tất toàn bộ pipeline lúc
15:14:18 UTC với `EXPERIMENT_EXIT=0`. Phần traffic kết thúc lúc 14:59;
export, build, HTTP controls và timing audit đều đã chạy xong.

- Đủ 24 episode/12 cặp, 96 request measurement: 48 benign và 48 attack,
  mỗi actor có 12 request mỗi nhãn. Response evidence replay đạt.
- HTTP và OPA coverage đạt 100% ở cả hai arm và từng episode. Runtime
  snapshot trước/sau đạt; freeze đã được kiểm lại sau khi hoàn tất.
- Export có 12.690 dòng Envoy, 69.054 dòng OPA và 73 dòng BFF; audit và
  toàn bộ hash đầu vào của schema HTTP controls đã được kiểm lại độc lập.
  Đây là số dòng log, không phải số request hay số thử nghiệm độc lập.
- Bảng feature có 339 cửa sổ: 200 benign, 79 attack, 60 attack_idle.
  Builder ghi nhận 60 trường hợp `unknown_or_mismatched_http_window` bị
  loại khỏi đánh giá bằng nhãn attack_idle; không chuyển thành benign. Số cửa sổ chồng lấn
  không được dùng như số lượt độc lập. Sau điều kiện history >=2h chỉ còn
  53 benign, 52 attack và 39 attack_idle; pilot không phải bộ train/test chính.
- B gốc có **0/12 cặp khác phân bố**; không thiếu B ở các cột đã audit.
  Tái tính B khớp bảng gốc. Counterfactual ghép chính xác 2.208 OPA event
  vào HTTP cũng cho 0/12 cặp khác biệt và 0 cửa sổ eligible thay đổi.
  Đây là kiểm độ nhạy offline, không phải feature pipeline online.
- Audit riêng ledger phiên đạt đủ 12 session/12 cặp; mọi measurement đúng
  actor, sau setup/washout và trong budget. Cặp dài nhất 1.093,846 giây
  (18,23 phút), dưới budget 1.500 giây. Audit này không thay bằng chứng
  server-side session hay coverage toàn hệ.
- Chạy lại 59 unittest liên quan: 7 session/timing và 52 collection/matched
  collector/collection code; tất cả đạt bằng `python -m unittest`.

**Kết luận hiện tại:** đường thu pilot mới đã chạy live thành công. Trong
workflow vehicle location này chưa quan sát phân tách phân bố B giữa các arm.
Điều đó không bác bỏ tương tác A–B hoặc giá trị B ở workflow khác. Không có
kết quả ML xác nhận mới, không tự nâng model cũ sang schema mới và không
chạy campaign 150 giờ từ pilot cân bằng này.

Bằng chứng:
`results/pair-session-pilot-20261116b/{stages.log,B-observability.json,timing-audit/audit.json,dataset/trace-quality.json,raw/c0001-matched-v3/export-audit.json}`.
Audit phiên có thể chạy lại bằng
`python3 results/pair-session-review-20261116/check_sessions.py`;
output `results/pair-session-review-20261116/session-audit.json`.

Kế hoạch tiếp theo và điều kiện campaign chính:
[KE-HOACH-SAU-PILOT-2026-11-16.md](KE-HOACH-SAU-PILOT-2026-11-16.md).

## Research live bổ sung — 16:00 UTC trở đi

Đã kiểm cả hai cluster, source trong image workshop và schema DB chỉ đọc.
Probe tạo report bằng tài khoản có xe bị chặn tại callback workshop→workshop
GET `/workshop/api/mechanic/receive_report`; ba hop của POST bên ngoài đều
OPA allow. Thiếu cạnh callback trong service ACL được xác nhận bằng log live.
Đã chuẩn bị patch candidate riêng và kiểm 6 ca OPA offline đạt, chưa thay live.
Replay verified vẫn chỉ hỗ trợ vehicle; callback chưa giữ correlation ID cha.
Xem [kết luận research và hướng ưu tiên](KET-LUAN-RESEARCH-LIVE-BOLA-2026-11-16.md).
Lỗi này cần xử lý để mở rộng workload hợp lệ, không tự chứng minh B có gain.

## Callback đã sửa và triển khai sau research

Theo yêu cầu sửa của người dùng, đã bổ sung ACL và NetworkPolicy cho callback
workshop→workshop GET `/receive_report?<query>`, cập nhật hai cluster và kiểm
đủ 6 replica OPA. 36 ca quyết định và 4 ca chặn qua mesh thật đạt. Hai actor
tạo được 2 report, 8 own/foreign reads qua gateway có body đúng và HTTP+OPA
coverage 100%. Image và các policy khác không đổi; cấu hình ổn định sau probe.
Xem [báo cáo bản sửa](SUA-WORKSHOP-CALLBACK-2026-11-16.md).
Đây là sửa workflow hợp lệ, chưa phải kết quả ML; collection freeze cũ được
giữ nguyên, manifest policy mới tách riêng và chưa mở campaign chính.

## Audit toàn chuỗi theo đề cương sau sửa callback

Đã rà hạ tầng live,7 proxy, policy/BFF, collector, feature/evaluator, shadow,
benchmark và evidence. Phát hiện BFLA GET admin còn lọt với role crapi-user;
các counterexample chứng minh hở gate volume và deny, lỗi kết luận cận trên
p99, và duplicate emission legacy. Chaos thật cho3/3 request403 khi OPA down
nhưng test chỉ nhận503 nên báo sai; đã khôi phục3 replica và legitimate200,
snapshot policy/image trước/sau khớp.139 unittest:138 đạt,1 lỗi fixture.
Báo cáo đầy đủ và thứ tự sửa:
[AUDIT-TOAN-BO-THEO-DE-CUONG-2026-11-16.md](AUDIT-TOAN-BO-THEO-DE-CUONG-2026-11-16.md).
Chưa sửa policy/model trong lượt audit, chưa mở campaign mới.
