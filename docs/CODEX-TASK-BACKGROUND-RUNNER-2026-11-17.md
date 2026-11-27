# Giao việc cho Codex: bộ chạy nền liên tục + sổ chunk (17/11/2026)

Người dùng chỉ cần nói với Codex: **"Đọc docs/CODEX-TASK-BACKGROUND-RUNNER-2026-11-17.md và làm theo."**
Repo: `~/KLTN/Zero-Trust-based-Security-Detection-and-Response`. Người viết tài liệu này (Claude) đang làm song song phần adapter tấn công
và đánh giá ML; hai bên **không sửa file của nhau**.

## 0. Bối cảnh ngắn
- Đề tài: phát hiện BOLA bằng XGBoost trên log Envoy (nhóm A) và log ủy quyền OPA (nhóm B) của hạ tầng Zero Trust, ứng dụng đích OWASP crAPI.
- Nhóm B mới (B_AUTHZ): BFF gắn thuộc tính `x-object-authz: <loại>:<owner|foreign|unknown>` (grant học từ own-list/tạo object của chính chủ); OPA chỉ ghi log.
  BFF live: `ztlab/bff:authz-20261116`. Chi tiết: `docs/B-AUTHZ-BOLA-2026-11-16.md`, `docs/PREREGISTRATION-B-AUTHZ-2026-11-17.md`.
- Cần một đợt thu dài ≥150 giờ nền (đồng hồ thật, liên tục) kèm 132 lượt tấn công chèn vào theo lịch (`tests/campaign_plan_v5.py`, do Claude làm).
- Phần của bạn (Codex): **nền lành tính liên tục + chia chunk + xuất log + sổ chunk có khai báo scenario_mix**.

## 1. Quy tắc bắt buộc (không thương lượng)
1. **Không sửa file đã đóng băng**: mọi file có hash trong `docs/*.sha256` (đặc biệt `docs/PREREGISTRATION-B-AUTHZ-2026-11-17.sha256`,
   `docs/BOLA-VERIFICATION-V5-2026-11-17.sha256`), `services/bff/*`, `opa/crapi-policies/*`, `tests/thesis_collection_v5.py`,
   `tests/matched_bola_v2.py`, `tests/pair_session_collector.py`. Chỉ **tạo file mới**. Cần đổi file cũ thì dừng và hỏi người dùng.
2. **Không đụng**: `ml/`, `docs/PREREGISTRATION*`, `docs/PHU-LUC*`, `tests/campaign_plan_v5.py`, `tests/test_campaign_plan_v5.py`,
   `ml/authz_evidence_quality.py`.
3. **Không đổi policy, không đổi image, không triển khai gì lên cluster** trong nhiệm vụ này. Không scale/xóa pod. Không thử chaos.
4. **Không khởi động đợt thu thật** (không chạy chạy nền dài, không chạy tấn công). Chỉ viết mã + unittest với đồng hồ giả, và (nếu người dùng cho phép
   từng lần) một lượt smoke ngắn ≤ 15 phút.
5. Không in/ghi cookie, token, mật khẩu vào log hay file kết quả. Mật khẩu lấy từ biến môi trường `CRAPI_PILOT_PASSWORD` (mặc định fixture của lab).
6. Mọi thư mục kết quả có dấu thời gian, không ghi đè (`Preserve previous output` như các script hiện có).
7. Lỗi thì dừng và ghi rõ, không tự thử lại vô hạn, không bỏ qua 401 kéo dài.
8. Báo cáo ngắn từng bước; nói thẳng khi một việc chưa kiểm chứng.

## 2. Việc cần làm

### 2.1 Bộ chạy nền: `tests/campaign_background_v5.py` (mới)
Chạy liên tục theo thời gian thật, cho **12 actor `victim01`…`victim12`** (đều là user thường, mỗi người 1 xe; đã kiểm live 17/11):
- Ba kịch bản, tên cố định để khớp khai báo trong kế hoạch:
  - `load`: tải lành tính nền (dashboard, community posts, đọc bài công khai) như warmup của `tests/matched_bola_v2.py`.
  - `n1_hard_benign`: người dùng lành tính đọc object **mới của chính mình** và nhiều object hợp lệ (tái dùng ý của `tests/crapi_load_n1.sh`).
  - `n2_noise`: nhiễu lành tính khác thường đã định trước (tái dùng `tests/crapi_noise_n2.sh`).
- **Bắt buộc**: mỗi actor gọi `GET /identity/api/v2/vehicle/vehicles` (own-list) **ít nhất một lần mỗi giờ, thời điểm ngẫu nhiên**, để sổ grant của BFF
  (TTL 24h trong Redis) luôn biết chủ của mọi xe. Ghi các lời gọi này vào ledger nền với nhãn `verified_label='benign'`.
- Tự đăng nhập lại mỗi actor **ngoài các cửa sổ đo**, tối đa mỗi 15 phút (Keycloak SSO idle 30 phút); không giữ một cookie sống cả đợt.
  Dùng lại cách đăng nhập của `tests/pair_session_collector.py` (`PairSessionClient.login`) và kiểm vai trò bằng `verify_login` trong
  `tests/thesis_collection_v5.py` (user thường, không có `crapi-admin|crapi-mechanic|soc-analyst`) bằng cách **import**, không sao chép sửa đổi.
- Đệm nền lành tính **mọi lúc** (không có khoảng trống >5 phút) để kết nối community → Postgres không rớt nhàn rỗi
  (xem `docs/BOLA-VERIFICATION-V5-2026-11-17.md`, mục cập nhật 17/11, `warm_community()`); nếu lần gọi community đầu tiên trả 401 thì thử tối đa 3 lần
  ở pha setup, 401 kéo dài thì dừng và báo.
- Nhịp độ vừa phải để không làm nghẽn lab (tham khảo: ~1 request mỗi 10 giây mỗi actor cho `load`, như `background_gap_seconds` trong
  `docs/THESIS-COLLECTION-V5.example.json`); phải đo và ghi lại tổng số request mỗi giờ.
- Một lệnh chạy: `python3 tests/campaign_background_v5.py run --out results/campaign-bg-<timestamp> --hours 156`, có `--dry-run` chỉ in kế hoạch.
- **Cách ly (đã quyết định, không cần hỏi lại):** `matched_bola_v2.ensure_isolation()` (gọi ở mỗi request của collector cũ) cấm mọi bộ sinh lưu lượng khác
  đang chạy, kể cả `crapi_load_n1.sh` và `crapi_noise_n2.sh`. Đợt thu này cố ý chạy nền và tấn công **đồng thời**. Vì vậy:
  1. Bộ chạy nền của bạn **không gọi** `ensure_isolation()` và **không import** `matched_bola_v2.Client`; hãy tự gửi request (curl/urllib, cùng cách đăng nhập),
     tên tiến trình chính phải là `campaign_background_v5.py`.
  2. Nếu bạn muốn tái dùng `crapi_load_n1.sh`/`crapi_noise_n2.sh` thì chạy chúng như tiến trình con của `campaign_background_v5.py`
     (cmdline của tiến trình cha chứa `campaign_background_v5.py`). Adapter tấn công của Claude sẽ vá `ensure_isolation` lúc chạy để chỉ cấm các bộ sinh
     **ngoài** nhóm {`campaign_background_v5.py`, `crapi_load_n1.sh`, `crapi_noise_n2.sh`}. Không sửa `tests/matched_bola_v2.py`.
  3. Dùng khóa riêng `/tmp/ztlab-campaign-bg.lock` (flock) để chỉ có một bộ chạy nền.

### 2.2 Chia chunk + sổ chunk: `tests/campaign_chunks_v5.py` (mới)
- Mỗi chunk dài 6–8 giờ. Mỗi chunk gồm: snapshot runtime trước (`tests/collection_runtime.py --out`), chạy nền, snapshot sau (`--compare`),
  chờ 15 giây, export log bằng `ml/loki_export_verified.py` (`--start t_start-180 --end t_end`) vào `raw/cNNNN-campaign-v5/`.
- Ghi **một dòng JSON mỗi chunk** vào `chunks.jsonl`, định dạng mà `ml/confirmation_executor.py` đọc (hàm `background_hours`):
  ```json
  {"chunk_id":"c0001-...","t_start":1795000000.0,"t_end":1795025000.0,"status":"valid","scenario_mix":["load","n1_hard_benign","n2_noise"]}
  ```
  `scenario_mix` phải đúng bằng danh sách trên (so sánh sau khi sắp xếp). `status` = `"valid"` **chỉ khi** QA chunk đạt: export đầy đủ,
  runtime trước/sau khớp, không dừng giữa chừng, không có khoảng trống nền >5 phút, độ phủ HTTP và OPA của log xuất ≥ 95% số request đã gửi.
  Ngược lại ghi `"invalid"` kèm trường `reason`. Không bao giờ sửa dòng đã ghi.
- Kèm `chunks-summary.json` (tổng giờ hợp lệ theo hợp khoảng thời gian, số chunk lỗi) tính bằng `ml/confirmation_executor.background_hours`
  (import, không sửa).

### 2.3 Kiểm thử
- `tests/test_campaign_background_v5.py` và `tests/test_campaign_chunks_v5.py` với đồng hồ giả (như `tests/test_b_research_v3.py`):
  kịch bản own-list đủ ≥1 lần/giờ/actor, đăng nhập lại ≤15 phút, không khoảng trống >5 phút, 401 kéo dài thì dừng,
  chunk lỗi được ghi `invalid`, `background_hours` cộng đúng hợp khoảng thời gian.
- Chạy toàn bộ: `~/ml-venv/bin/python -m unittest discover -s tests -p "test_*.py"` phải đạt (hiện 217 test).

### 2.4 Tài liệu ngắn
`docs/CAMPAIGN-BACKGROUND-RUNNER-2026-11-17.md`: cách chạy, tham số, định dạng `chunks.jsonl`, giới hạn đã biết. Không tuyên bố đã thu dữ liệu hay đạt 150 giờ.

## 3. Tiêu chí hoàn thành (báo lại cho người dùng)
1. Các file mới ở mục 2 tồn tại, unittest mới đạt, toàn suite đạt.
2. `--dry-run` in được kế hoạch 156 giờ, số chunk, lịch own-list ngẫu nhiên mỗi actor.
3. Một lượt smoke ≤15 phút chỉ **khi người dùng cho phép**: 3 actor, 1 chunk ngắn; kiểm ledger nền, sổ chunk, export log.
4. Danh sách file đã tạo, file đã đọc, và mọi điểm chưa kiểm chứng.

## 4. Giao diện với phần của Claude (để không đụng nhau)
- Kế hoạch tấn công: `tests/campaign_plan_v5.py` sinh 132 đơn vị tuần tự (mỗi đơn vị 30 phút, cách nhau 65 phút).
- Adapter tấn công (Claude làm, file `tests/campaign_adapter_v5.py`) chạy **đồng thời** với nền của bạn, dùng phiên đăng nhập mới riêng cho mỗi đơn vị.
  Hai bên chia sẻ cùng 12 tài khoản, nên nền của bạn **không được** gọi vào các object của actor khác (chỉ object của chính mình và nội dung công khai).
- Sổ chunk của bạn là đầu vào `ml/confirmation_executor.py accept --chunks chunks.jsonl`.
