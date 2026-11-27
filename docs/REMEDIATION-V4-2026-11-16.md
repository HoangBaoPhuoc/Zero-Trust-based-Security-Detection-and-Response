# Trạng thái sửa code và kiểm chứng — 16/11/2026

Bản này cập nhật báo cáo audit 17 mục. **Chưa kết luận đã đóng toàn bộ 17 mục hoặc đạt toàn bộ đề cương.** Phân biệt bản vá đã chạy trên lab, code mới đã kiểm thử, và bằng chứng thực nghiệm còn thiếu. Giữ nguyên dataset, model và manifest lịch sử; không dùng bản vá để hồi tố kết quả cũ.

## Đã sửa và triển khai trên lab

- BFF và OPA yêu cầu `crapi-admin` cho cả GET/HEAD/OPTIONS trên endpoint admin. Thêm HEAD vào route API để request không rơi vào frontend proxy. BFF dùng image `ztlab/bff:repair-20261116-2` trên AWS.
- Khớp source Rego trong bộ nhớ **6 replica OPA**, kiểm **360 ca role/method/path**. Tài khoản thường bị chặn **6/6 thao tác admin**, gồm GET và HEAD. Đọc hợp lệ vẫn 200. Kiểm thử tài khoản admin từ cấu hình cũ chưa đăng nhập thành công; chưa có bằng chứng live admin-positive, không đổi mật khẩu hay nới policy để làm test qua.
- Timeout ext_authz khai tường minh **1 giây**, `failOpen: false`; đọc cấu hình thực tế đủ **7 proxy** AWS/OpenStack. Đây là trần chờ phục vụ vận hành, không phải phép đo overhead 20ms. Test tắt OPA: **3/3 trả 403**, khôi phục đủ 3 replica và baseline trở lại 200. Chưa làm thí nghiệm PDP treo có kết nối để đo deadline thực tế. [Trường cấu hình Istio](https://istio.io/latest/docs/reference/config/istio.mesh.v1alpha1/#MeshConfig-ExtensionProvider-EnvoyExternalAuthorizationGrpcProvider).
- Incident analyzer nhận entity/model/score ID và khoảng thời gian được chấm; lấy log đúng khoảng đó thay vì lúc nhận alert. Lỗi truy vấn, cảnh báo Loki và chạm giới hạn kết quả được đánh dấu partial; không biến thành empty-success. Kiểm payload thời gian ở đầu vào. Image `ztlab/incident-analyzer:repair-20261116-2`.
- Kiểm lại 8 lượt own/foreign trên vehicle và mechanic report: đều 200, nội dung đúng fixture. Bản vá BFLA không vá lỗ hổng BOLA của ứng dụng đích.

## Code mới và gate đã sửa

- `tests/thesis_collection_v4.py`: hai workflow; giữ bằng chứng JSON của từng response, ownership từ own-list và report từ creation dưới phiên owner/VIN tương ứng. Replay kiểm hash, object/path, VIN tạo report và kết quả thực tế. Tách `origin_label` và `actual_outcome`: BOLA bị chặn vẫn là request tấn công; không chỉ chọn exploit thành công. Authentication thất bại/response không xác minh được bị fail QA.
- `ml/request_origin_labels.py`: có request BOLA đã xác minh thì cửa sổ dương, kể cả khi có ngữ cảnh hợp lệ/không rõ. Unknown-only không được coi là benign. Cửa sổ nhiều episode bị báo và pipeline từ chối; không tùy tiện gán cluster bootstrap. Chưa suy diễn callback con từ thời gian gần nhau.
- `features.py` / `verified_collection.py`: chọn đúng replay/nhãn theo protocol v4, giữ kiểm export, trace, response và runtime; quality kiểm pacing, object familiarity, matched arms và washout. Hash runtime bổ sung mesh config, AuthorizationPolicy, PeerAuthentication và NetworkPolicy ở cả hai cluster.
- `tests/audit_thesis_dataset.py`: đếm BOLA riêng, hợp nhất khoảng thời gian để bỏ trùng; tách recorded volume khỏi independent runs và QA background. Không còn tự PASS đề cương bằng UUID và elapsed time.
- `tests/crapi_access_denied.sh`: chỉ 403 mới được tính; cần tất cả ca qua, thiếu caller thì fail. Live **14/14** qua. `chaos_opa_failover.sh`: chấp nhận 403/503 và cần 3/3; timeout không được tính là bằng chứng chặn.
- `tests/perf_overhead.py`: bỏ khẳng định sai rằng p99(full)−p99(app-only) là cận trên của p99 overhead. JSON đặt nghiệm thu 20ms là chưa xác lập, giữ chênh lệch quantile như số mô tả. Chưa có phép đo mới chứng minh ngưỡng.
- `ml/score.py`: score ID bền qua restart, gồm model artifact hash/entity/window/threshold; tránh phát lặp cùng cửa sổ trong một output. Truyền scored interval trước khi tạo gói bằng chứng. Ghi score trước delivery; delivery vẫn best-effort, chưa có durable retry/outbox.
- `ml/online_shadow_v4.py`: SQLite lưu first-observed time, cutoff chung HTTP/OPA, window 300s/step 60s, 2h prospective warmup, kiểm QA/trace và chặn hai writer. Dùng đúng feature functions và bundle/schema kiểm hash. Không nhận owner/label/episode làm đầu vào. Late events không sửa score đã phát. Lưu raw export và audit cho mỗi poll. Chưa có model mới đã train/freeze để kiểm end-to-end predictions/notification 24h; không dùng model legacy thay thế.
- `bola_experiment.py score`: phân biệt vượt ngưỡng với alert đủ điều kiện; cold/QA kém/chưa kiểm availability không phát operational alert.
- `ml/confirmation_plan.py`: validator/freeze sampling tương lai, giờ union, tối thiểu 100 đơn vị BOLA và 150h, holdout, history buffer, fixed stopping, hash nguồn/model và phát hiện sửa freeze. Đây là helper tiền đăng ký; chưa phải executor lịch campaign hoặc bằng chứng độc lập thống kê. `confirm` vẫn báo sampling acceptance chưa hoàn tất.
- Sửa FakeClient lỗi `last_seen`/dashboard. Thêm hồi quy quyền admin, nhãn blocked BOLA, VIN/creation tampering, duplicate emission, deadline/restart, parity online/offline và freeze nguồn.
- `policy/enforcement-scope.json`: ghi rõ mẫu số 7 workload HTTP và ngoại lệ datastore/SMTP/control plane. Không đổi “7/7 HTTP proxy” thành “100% mọi kết nối hệ thống”.

## Đối chiếu 17 mục audit

| Mục | Trạng thái sau lượt sửa |
|---|---|
| A01 BFLA GET admin | Vá và kiểm live âm tính; còn fixture live admin-positive |
| A02 collector chỉ vehicle | V4 có vehicle/report và replay cả hai; chưa chạy collector v4 nhiều giờ trên lab |
| A03 success-only label | Đã tách origin/outcome và kiểm hồi quy; dataset cũ không được đổi nhãn âm thầm |
| A04 background/internal attribution | Cải thiện nhãn và exclusion; callback con đã có phép ghép nội dung+khoảng thời gian (xem `CORRELATION-VA-EXECUTOR-2026-11-16.md`); **còn thiếu background đa workflow ghi ledger và chạy live collector v4.1** |
| A05 100 BOLA / 150h QA | Vá gate đếm sai; **chưa có bằng chứng mới đủ độc lập và 150h QA** |
| A06 B tăng đóng góp | **Chưa chứng minh**; cần quan sát B có tín hiệu sau strong HTTP controls rồi đánh giá cố định |
| A07 prospective freeze | Có executor + acceptance + cổng confirm (test offline); **chưa có adapter live, chunk nền chưa ghi `scenario_mix`, chưa chạy thật** |
| A08 overhead | Đã bỏ kết luận sai; **phép đo hợp lệ để nghiệm thu 20ms còn thiếu** |
| A09 timeout | Nguồn/live 7 proxy có 1s fail-closed; còn stall-deadline test |
| A10 chaos status | Đã vá và live PASS 3/3 + recovery |
| A11 deny gate | Đã vá và live PASS 14/14 |
| A12 online scorer | Có code, parity/restart/warmup tests; còn end-to-end với bundle mới và phiên shadow dài |
| A13 arrival deadline | Có first-observed store và cutoff chung; còn dữ liệu prospective train/eval theo cutoff và kiểm vận hành dài |
| A14 evidence interval | Đã vá, kiểm live interval; lỗi/truncation được đánh dấu partial; attribution từng request và retry bền còn thiếu |
| A15 test cũ | Đã vá; unit suite và service-image checks qua |
| A16 phạm vi 100% | Mẫu số/ngoại lệ được ghi rõ; **chưa đạt claim 100% toàn hệ thống** |
| A17 release/default runner | Runner v4, hướng dẫn và manifest riêng; manifest cũ giữ lịch sử |

## Cách dùng bản mới

Development collector: `bash scripts/run_thesis_collection_v4.sh`. Lượt này có warmup 2h và nhiều episode/washout nên kéo dài nhiều giờ. Chưa tự khởi chạy trong lượt sửa code; không đồng thời chạy generator khác. Output mới mỗi lần, không nối vào dataset cũ.

Online shadow sau khi có model đúng release:

```bash
$HOME/ml-venv/bin/python ml/online_shadow_v4.py \
  --model /absolute/path/to/new/bundle.joblib --out results/shadow-v4-new-run
```

Mặc định chỉ ghi score; SQLite/raw audit có thể tăng dung lượng theo số poll. `--post` là tùy chọn gửi vào lab incident analyzer. Không có containment tự động.

Thứ tự tiếp theo: hoàn thiện correlation/background và sampling executor → chạy pilot v4 → xem tín hiệu B sau strong HTTP controls → freeze model + lịch thu → campaign confirmation/negative controls/SHAP → shadow prospective đủ exposure → đo overhead bằng thiết kế phù hợp. **Code không thể bảo đảm A+B > A; nếu B vẫn hằng theo cặp thì phải báo kết quả đó, không làm yếu A hoặc trộn nhãn vào B.**

## Bằng chứng

Thư mục `results/remediation-20261116/`: log build/import/rollout, `opa-rbac-verification.json`, `bfla-regression-2.log`, `access-denied-regression.log`, `chaos-opa.log`, `active-proxy-state.json`, `incident-interval-live-final.json`, `workflow-probe/result.json`, `unit-tests.log`, `incident-service-tests.log`, runtime snapshot và live-ingestion audit đã hoàn tất. Live ingestion đọc 245 event, có 0 cửa sổ đủ điều kiện ở lần lấy đầu: đây không phải FPR=0. Unit suite qua 150 test và kiểm trong image incident-analyzer qua 3 test. Các probe ngắn là bằng chứng chức năng; không phải dataset nghiệm thu.
