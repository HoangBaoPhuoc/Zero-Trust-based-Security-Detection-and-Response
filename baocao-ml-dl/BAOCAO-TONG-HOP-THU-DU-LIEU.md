# BÁO CÁO TỔNG HỢP — THU DỮ LIỆU (GIAI ĐOẠN B → C) VÀ ĐỐI CHIẾU ĐỀ CƯƠNG

Ngày lập: 2026-10-29. Cập nhật: 2026-10-30 (§1, §4.5, §5.2, §6.1, §7.2, §8, §9). Nhánh: `feat/phase-c-freeze-gate2`.

Báo cáo này tổng hợp từ các tài liệu và số liệu đã có trong repo (`baocao-ml-dl/*`,
`docs/BAOCAO-GATE4.md`, `docs/FEATURES-GIAIDOAN-C.md`, `HUONG-DAN-TIEP-THEO-VM.md`,
`baocao-hatang/HAN-CHE-VA-HUONG-PHAT-TRIEN.md`) và từ các thao tác trong phiên làm việc
ngày 29/10. Chỗ nào là suy luận chứ chưa được đo, báo cáo ghi rõ là "suy luận" hoặc
"chưa kiểm chứng". Không có con số nào ở đây được làm đẹp.

---

## 1. Tóm tắt một trang

| Câu hỏi | Trả lời ngắn |
|---|---|
| Đề cương cần gì? | Hạ tầng Zero Trust chạy thật trên OpenStack + AWS; bộ dữ liệu log có nhãn (≥150 giờ nền, ≥100 lượt tấn công độc lập); XGBoost 3 cấu hình (baseline / A / A+B) phát hiện BOLA; dịch vụ chấm điểm shadow mode; cảnh báo kèm bằng chứng. |
| Hạ tầng (Giai đoạn A) | Hoàn thành và đã kiểm toán thực thi trên cụm đang chạy. |
| Đợt thu 150 giờ đầu tiên (12–18/10) | Thu được 51,3 giờ hợp lệ, 160 lượt tấn công. **Bị loại bỏ** vì lỗi đường tắt entity (mọi lượt BOLA đều do `testuser01`), không sửa lại được, phải thu lại. |
| Sửa lỗi | Luân phiên kẻ tấn công BOLA qua 3 tài khoản, tăng trọng số BOLA, sửa gán nhãn, sửa nhiều lỗi vận hành và lỗi đường dẫn (xem §4). |
| Cổng 2 giờ | gate2 → gate3 (bị kill) → gate4 (`GO`) → gate5 (đã chạy). |
| Đợt thu thử trước khi thu thật (28–29/10) | 7,83 giờ hợp lệ, 2 khúc, 0 gap, 0 aborted. Phát hiện và sửa 1 lỗi ở bước gate cộng dồn. |
| Hiện tại (30/10) | Thu thật bắt đầu 2026-10-29 13:07Z (tmux `real`, `results/real/`, mục tiêu 150 giờ, khúc 370 phút). **Đã dừng lúc 02:12Z ngày 30/10** vì mất đường hầm tới AWS (§6.1); mới có **6,17 giờ hợp lệ** (khúc `c0001`). Đến 12:07Z bastion AWS vẫn không truy cập được. |
| Chất lượng dữ liệu khúc `c0001` | Khúc sạch về mặt vận hành (N1 chỉ 0,054% non-200, 0 gap), nhưng **tín hiệu BOLA trong đặc trưng yếu hơn kỳ vọng** và nhãn/tài khoản bị trộn với nhiễu N2 (§9). Cần xử lý trước khi chạy tiếp 144 giờ. |
| Điểm còn rủi ro lớn | (1) Nhóm B chưa chứng minh được đóng góp (gate4). (2) Độ trễ p99 ≤ 20 ms đầu-cuối chưa chứng minh. (3) Cảnh báo từ ML chưa nối vào `incident-analyzer`. (4) Phạm vi `same-user` cần đủ mẫu dương. |

---

## 2. Đề cương kỳ vọng gì

Nguồn: `DeCuongChiTiet_KLTN_ZTA.pdf` (đề tài "Phát hiện tấn công vượt quyền bằng học máy
dựa trên nhật ký danh tính và ủy quyền của hạ tầng Zero Trust cho hệ thống microservices
trong môi trường hybrid-cloud", thời gian 01/09/2026 – 01/01/2027).

### 2.1 Luận điểm trung tâm

Chính sách tĩnh của PDP xử lý được BFLA và lateral movement (quan hệ quyền cố định giữa
endpoint). Nhưng BOLA là truy cập hợp lệ về mặt phương thức, chỉ sai ở chỗ bản ghi không
thuộc về người gọi, nên PDP không có cơ sở chặn. Đề tài dùng **log danh tính workload và
quyết định ủy quyền** (access log Envoy + decision log OPA) để học máy phát hiện BOLA ở
mức microservice.

### 2.2 Các chỉ tiêu định lượng (mục 7 của đề cương)

| Nhóm | Chỉ tiêu |
|---|---|
| Hạ tầng | 100% lời gọi nội bộ qua mTLS với SPIFFE ID và đi qua PDP tập trung; toàn bộ kịch bản BFLA, lateral movement và truy cập từ thiết bị không đạt posture bị chặn tại PDP. |
| Dữ liệu | Tối thiểu **100 lần chạy tấn công độc lập** và tối thiểu **150 giờ** lưu lượng nền, kèm mã nguồn sinh dữ liệu và định nghĩa đặc trưng để tái lập. |
| Mô hình | Cấu hình A+B đạt **recall ≥ 0,80 tại FPR 1%** cho BOLA, tính theo cửa sổ 5 phút; vượt baseline ngưỡng và cấu hình chỉ nhóm A, với bootstrap CI 95% của chênh lệch PR-AUC không chứa 0. |
| Độ tin cậy | Recall ≥ 70% trên biến thể tấn công không có trong tập huấn luyện; đối chứng âm cho PR-AUC xấp xỉ base rate. |
| Vận hành | Độ trễ phụ trội do mTLS và ủy quyền tập trung **≤ 20 ms ở p99**, đo trên cùng một lời gọi giữa hai dịch vụ; độ trễ cross-cloud báo cáo riêng; dịch vụ chấm điểm chạy song song, không nằm trên đường xử lý đồng bộ. |
| Sản phẩm | Ma trận kiểm soát truy cập và policy Rego, mã nguồn, tài liệu triển khai, báo cáo khóa luận. |

### 2.3 Phương pháp (mục 6) — 5 bước

1. Hạ tầng và mặt phẳng chính sách, đóng băng chính sách trước khi sinh dữ liệu.
2. Đặc trưng và pipeline: cửa sổ 5 phút, trượt 1 phút, theo từng thực thể; cửa sổ dương nếu
   chứa ≥1 lời gọi thuộc một lượt tấn công; đặc trưng chia hai nhóm A và B.
3. Sinh dữ liệu: nền lành tính + hành vi khác thường xác định trước; tấn công dùng kịch bản
   BOLA chuẩn của OWASP cho crAPI cộng biến thể thủ công; ≥100 lượt độc lập.
4. Huấn luyện và đánh giá: XGBoost, ba cấu hình, chia theo thời gian có đệm chống rò rỉ,
   PR-AUC và recall tại FPR cố định (không dùng accuracy), kiểm tra shortcut learning,
   đối chứng âm, biến thể chưa thấy, SHAP.
5. Tích hợp cảnh báo: dịch vụ chấm điểm song song ở shadow mode, đo FP thực tế, phát cảnh
   báo kèm bằng chứng cho người vận hành, không tự động thực thi.

---

## 3. Các trường dữ liệu chi tiết

### 3.1 Nguồn log và trường thô

| Luồng (Loki) | Nhãn | Trường chính |
|---|---|---|
| `envoy-access` | method, path, response_code, source_ip | timestamp, response_time (ms), upstream_service_time, upstream, bytes_sent, trace_id, svid, response_flags |
| OPA decision log | — | decision (bool), action (method), resource (path), svid (= source_principal), destination_principal, device_posture, device_trust, step_up (acr), decision_id |
| `bff-audit` | job, namespace, cloud | event, ts, sid, request_id, username, email, roles, acr, path, reason/error, status |
| `posture-agent` | job, cloud | event, workload, pod, image, compliant, reasons |
| Keycloak/identity | — | `LOGIN_ERROR` (nguồn brute-force) |

Khóa ghép: theo request `envoy.trace_id == bff.request_id` (nhưng BFF chỉ ghi sự kiện xác
thực chứ không ghi từng request API nên tỉ lệ khớp chỉ khoảng 0,6%, xem báo cáo C1); theo
phiên gom `bff-audit` theo `sid`; OPA ghép với envoy theo (thời điểm, principal, method,
path). Nhãn gán **ngoại tuyến** từ `tests/runs.jsonl` theo cặp (thực thể, [t_start, t_end]),
không chèn marker vào lưu lượng để tránh rò rỉ nhãn.

### 3.2 Bảng đặc trưng v2 (`ml/features_v2.py`)

Cửa sổ 300 s, trượt 60 s, theo từng thực thể (user hoặc workload). Cột meta: `chunk_id`,
`window_start`, `window_end`, `entity`, `entity_type`, `label`, `run_id`, `scenario`,
`variant_group`, `hist_sec`. Nhãn: `benign`, `benign_noise`, `attack`, `attack_idle`
(cửa sổ nằm trong lượt tấn công nhưng không chứa request nào của lượt, bị loại khỏi cả
train và test).

**Nhóm A — đặc trưng HTTP thông thường, gồm cả đặc trưng gắn người dùng với mã đối tượng
(14 trường)**

| Trường | Ý nghĩa |
|---|---|
| `n_req` | Số request trong cửa sổ |
| `pct_4xx`, `pct_5xx` | Tỉ lệ mã 4xx / 5xx |
| `n_path` | Số path phân biệt (đã chuẩn hóa tham số) |
| `path_entropy` | Entropy phân bố path |
| `rw_ratio` | Tỉ lệ đọc (GET/HEAD/OPTIONS) trên ghi (POST/PUT/PATCH/DELETE) |
| `gap_mean`, `gap_cv` | Trung bình và hệ số biến thiên của khoảng cách giữa các request |
| `bytes_sum`, `bytes_max` | Tổng và lớn nhất của bytes trả về |
| `rt_p95` | Phân vị 95 của thời gian phản hồi |
| `n_obj` | Số mã đối tượng phân biệt được truy cập (UUID, `/<tài nguyên>/<số>`, ID chuỗi mờ, tham số `*_id`) |
| `n_obj_new` | Số mã đối tượng **chưa từng thuộc tập truy cập của chính thực thể này** (tính nhân quả, chỉ nhìn quá khứ) |
| `frac_obj_new` | `n_obj_new / n_obj` |

**Nhóm B — đặc trưng chỉ có trong môi trường Zero Trust (12 trường)**

| Trường | Ý nghĩa |
|---|---|
| `n_dst` | Số danh tính đích (SPIFFE) phân biệt |
| `n_pair` | Số cặp (nguồn, đích) phân biệt |
| `n_pair_new` | Số cặp chưa từng thấy trên toàn hệ thống |
| `deny_count`, `deny_rate` | Số và tỉ lệ request bị PDP từ chối (hoặc 401/403) |
| `xcloud_ratio` | Tỉ lệ lời gọi vượt ranh giới OpenStack–AWS, suy từ SPIFFE ID (id mã hóa cloud nơi workload chạy) |
| `n_xcloud_pair_new` | Số cặp gọi cross-cloud chưa từng thấy |
| `stepup_present` | Có step-up OTP (`acr=high`) trong cửa sổ |
| `posture_bad` | Có tư thế thiết bị không đạt |
| `n_route` | Số tuyến (đích, path) phân biệt |
| `n_route_new_ent` | Số tuyến mới **theo từng thực thể** (khác `n_pair_new` tính toàn hệ thống) |
| `edge_entropy` | Entropy phân bố cạnh gọi (nguồn→đích) |

**Baseline đối chứng (`V2_BASELINES`)**: luật ngưỡng đơn trên `deny_rate` và trên
`n_obj_new`.

### 3.3 Ứng viên rò rỉ phải rà (`FEATURES-GIAIDOAN-C.md`)

Path/endpoint chỉ kịch bản tấn công gọi; mã đối tượng chỉ script tấn công chạm; username chỉ
dùng cho tấn công; chữ ký event cố định của nhiễu N2; marker hoặc User-Agent của script; nhịp
đều tăm tắp của nền N1. Các đặc trưng dạng path/định danh cụ thể bị loại khỏi bảng theo quy
tắc của pipeline.

### 3.4 Ba nguồn lưu lượng

- **N1**: tải hợp lệ, nhịp ngẫu nhiên, phiên rải qua nhiều tài khoản.
- **N2**: nhiễu khó (thử lại, bỏ dở step-up, sai vai trò, hết phiên, suy giảm tư thế thiết bị).
- **A**: chiến dịch tấn công theo `policy/variant-split.yaml` (25 biến thể, chia train và
  holdout), gồm bola, bfla, brute_force, large_response, lateral_movement,
  access_denied_spike, privilege_escalation. Chỉ họ **bola** là mục tiêu ML.

---

## 4. Lỗi gặp phải và cách sửa (theo thứ tự thời gian)

### 4.1 Đợt thu đầu tiên (12–18/10/2026) — 51,3 giờ, bị loại

| # | Vấn đề | Cách xử lý |
|---|---|---|
| 1 | Pool nạn nhân BOLA tụt dưới 10 theo thời gian (bài của nạn nhân bị N1/N2 đẩy ra khỏi 930 bài gần nhất), 3/19 lượt khúc 1 bị aborted. | `crapi_bola.sh` quét lũy tiến đến khi đủ victim (trần 200 trang); nghiệm thu 10/10. Phát hiện thêm lỗi cú pháp bash và race condition khi đếm trang. |
| 2 | Bộ kiểm rò rỉ định danh/path mù vì ồn (2392 định danh, 77 path bị gắn cờ). | Nâng `min_occ` lên 10 → còn 18 định danh, 76 path, toàn bộ lệch về `benign`, không có đường tắt về phía attack. |
| 3 | Ba họ tấn công không sinh nhãn; chủ thể người dùng không có đặc trưng Envoy. | Báo cáo C1: log thô có dữ liệu (Envoy ghi `trace_id`, `source_ip` nhưng không có username → phải join qua `sid`/BFF); sửa gán nhãn trong `features_v2.py`. |
| 4 | Khúc 8 bị gap; khúc 10–13 bị aborted do vòng thu bị kill/restart; khúc 14–15 aborted vì `bff=0` (WireGuard down). | Thêm quy tắc dừng theo `low_quality`, `ABORT_STREAK_MAX`, ngưỡng aborted theo khúc. Tổng hợp lệ chốt 51,334 giờ. |
| 5 | **Lỗi đường tắt entity (lỗi chí mạng)**: mọi lượt BOLA đều chạy bằng `testuser01` nên mô hình học "nhận ra `testuser01`" thay vì học hành vi BOLA. Phép kiểm `same-user` (do nhóm tự đặt thêm, không có trong đề cương) không đủ mẫu âm để chạy. | **Không sửa lại được dữ liệu cũ, phải thu lại** (ghi trong `HUONG-DAN-TIEP-THEO-VM.md`). |

Kết quả khúc 1 của đợt này vẫn là số tham khảo: `model_auc` 0,9858, `fpr_by_window` 0,003,
nhưng `recall_by_run` train bằng 0, `precision_by_window` tụt còn 0,357 và độ trễ phát hiện
trung vị 569,5 giây ở cửa sổ 60 giây.

### 4.2 Sửa đường tắt entity (commit "Giai đoạn C")

| File | Thay đổi |
|---|---|
| `tests/lib/crapi_common.sh` | Thêm `CRAPI_ATTACKER_POOL=(testuser01 testuser02 merchant01)`, cả ba đều có role `crapi-user`. |
| `tests/crapi_bola.sh` | Đăng nhập bằng `$CRAPI_ATTACKER` do orchestrator chỉ định, không cứng `testuser01`. |
| `tests/crapi_campaign_phaseb.sh` | Luân phiên kẻ tấn công qua pool, chỉ cho họ bola; thêm `BOLA_WEIGHT=3` để BOLA chiếm khoảng một phần ba số lượt (mục tiêu ≥100 lượt BOLA trong 150 giờ). |
| `tests/crapi_load_n1.sh`, `crapi_noise_n2.sh` | Phiên nền rải qua pool, `testuser02` và `merchant01` có lưu lượng lành tính. |
| `tests/crapi_brute_force.sh` | Keycloak trả 5xx thì abort, không ghi `status=attack`. |
| `ml/features_v2.py` | Nhận dạng ID chuỗi mờ, gán user theo cookie hoặc JWT, đặc trưng "mới" tính nhân quả, khớp entity chính xác, đặc trưng cross-cloud từ SPIFFE ID. |

### 4.3 Chuỗi cổng 2 giờ (27–28/10)

| Vòng | Kết quả | Vấn đề và xử lý |
|---|---|---|
| gate2 (27/10) | `NO_RULE_TIE`: mô hình không tốt hơn luật `deny_count>0`, chưa tạo được `eval_report.md`. | — |
| gate3 (28/10) | Bị kill sau khoảng 48 phút (5/25 biến thể). | SSH timeout gửi SIGHUP vào job foreground. Sửa bằng `trap '' HUP` trong `run_gate2h.sh` và chạy trong tmux. |
| **gate4** (28/10) | Chạy trọn vẹn, `VERDICT: GO`. | `seed_posts` đạt 14/15 do 401 thoáng qua → thử lại 3 lần; phép đo nhịp BOLA báo FAIL do lời gọi N1 lọt vào cửa sổ đo → đổi tiêu chí sang IQR (**đổi sau khi thấy FAIL**, cần ghi rõ trong luận văn; median cách nhau khoảng 29 lần: 0,70 s so với 20,5 s). |
| gate5 | Đã chạy; trong kiểm tra pipeline của phiên này, bảng đặc trưng chỉ còn 5 khúc, phạm vi `same-user` không đủ mẫu để đánh giá. | — |

**Kết quả gate4 (chỉ 8 lượt BOLA, 2 giờ; chưa kết luận thống kê được):**

| Phạm vi | A (PR-AUC) | A+B (PR-AUC) | Recall A+B tại ngưỡng val | Ghi chú |
|---|---|---|---|---|
| `all` | 0,9728 | 0,9446 | 0,92 (đạt ≥0,80) | A+B không vượt A, CI [−0,0624; 0,0] |
| `user` | 0,9739 | 0,9693 | 0,96 | Baseline `n_obj_new` đạt 0,9648; đối chứng âm 0,2915 so với base rate 0,1202 (chưa đạt) |
| `same-user` | 0,9792 | 0,9693 | 0,96 | FPR của A+B 2,5% thấp hơn A 6,8% (dấu hiệu nghiêng về B nhưng mẫu quá nhỏ); đối chứng âm 0,422 so với 0,1748 (chưa đạt) |

Phân tích AUC từng đặc trưng ở `same-user`: A rất mạnh (`n_obj_new` 0,978, `frac_obj_new`
0,959, `n_obj` 0,924); nhóm B gần như không có tín hiệu (`n_pair` 0,563, `deny_count`
0,446, `posture_bad` 0,490), ngoại trừ `xcloud_ratio` 0,760 (chưa rõ nguồn gốc). Lý do suy
luận: BOLA dùng tài khoản hợp lệ gọi đúng endpoint được phép, PDP cho phép tất cả nên cặp
gọi, số đích và tỉ lệ từ chối không đổi.

Các vấn đề còn mở từ gate4 (§5 của `BAOCAO-GATE4.md`): quy mô dữ liệu quá nhỏ; lượt BOLA
phân bố không đều qua các khúc (train chỉ 1 lượt dương, khúc cuối không có cửa sổ attack);
nhóm B chưa chứng minh đóng góp; baseline `n_obj_new` quá mạnh; 54% sự kiện OPA không gán
được user; họ `lateral_movement` không sinh cửa sổ attack; hai lượt `large_response`
`slow_drip` bị abort (ngoài phạm vi ML, cố ý không sửa).

### 4.4 Đợt thu thử (28–29/10) và các sửa trong phiên làm việc này

Đợt thu thử dùng khúc 100 phút (một phần khúc 370 phút) với mục tiêu 7,5 giờ. Kết quả:
**7,834 giờ hợp lệ**, 2 khúc, 0 gap, 0 aborted; kịch bản lateral movement và brute force
PASS; các kiểm tra checkpoint 4h30 PASS (SVID gia hạn, non-200 chỉ 0,077%, log liên tục).

| # | Vấn đề | Cách xử lý |
|---|---|---|
| 1 | **Gate cộng dồn cuối vòng thu bị `FileNotFoundError`**: `tests/phaseb_collect_loop.sh` ghi cứng `results/b4/...` (dòng 200–205) trong khi vòng chạy với `RESULTS_ROUND=final`. Lỗi này sẽ làm hỏng cả đợt thu thật ở bước cuối. | Thay bằng `${RESULTS_ROUND}`. Vì khối Python trong heredoc có dấu nháy nên truyền biến qua môi trường và đọc bằng `os.environ`. Đã kiểm tra danh sách thư mục khúc trỏ đúng; **chưa chạy lại gate cộng dồn** vì gate chỉ nên chạy một lần. |
| 2 | Tiêu chí recall mâu thuẫn: `FEATURES-GIAIDOAN-C.md` chốt recall theo lượt, đề cương quy định theo cửa sổ 5 phút. | Lấy đề cương làm chuẩn: recall theo cửa sổ 5 phút tại FPR 1% (≥0,80; ≥0,70 trên biến thể chưa thấy) là tiêu chí chính. Recall theo lượt giữ làm số bổ sung. |
| 3 | Recall theo lượt dễ cao theo cấu trúc với lượt dài. | `ml/evaluate.py` thêm `detection_delay` (trung vị, p90, max giây từ cửa sổ dương đầu của lượt đến cửa sổ đầu tiên bị gắn cờ). Đã thử trên dữ liệu giả và trên dữ liệu gate5; chưa chạy trên dữ liệu thu thật. Đây là phần chặt hơn đề cương. |
| 4 | `results/final/FROZEN.sha256` không còn khớp với `ml/evaluate.py` sau chỉnh sửa mục 3. | Trước khi thu thật, đóng băng lại ở `results/real/FROZEN.sha256` và kiểm tra khớp. Thay đổi này chỉ thêm một metric, không đổi ngưỡng, mô hình hay cách tính recall, và chưa xem kết quả mô hình thật nào. **Cần ghi rõ trong luận văn.** |
| 5 | Kiểm tra pipeline `evaluate.py` cần ≥6 khúc (mặc định). | Chạy thử với `--test-chunks 2 --buffer-chunks 1` trên gate5 (5 khúc): pipeline chạy hết (`EXIT=0`); các con số không có ý nghĩa vì dữ liệu quá nhỏ. |
| 6 | 10 file sửa chưa commit (tần suất BOLA, preflight, seed, v.v.). | Commit thành 2 commit: `912766af` (tiêu chí recall, độ trễ phát hiện, sửa đường dẫn gate) và `aa3db079` (chuẩn bị thu thật). Không có trailer co-author, tác giả `verstecktH0311`. Chưa push. |

Kiểm tra tần suất BOLA: khúc 2 (bản script có `BOLA_WEIGHT=3`) có 3 lượt BOLA trên 6 lượt
tấn công, khoảng 1,8 lượt BOLA mỗi giờ. Ước tính cho 150 giờ khoảng 180 lượt BOLA, vượt
ngưỡng 100 ngay cả khi một số lượt bị aborted. Đây là ước tính từ một khúc, chưa phải
số đo cuối cùng.

### 4.5 Tổng hợp: các thay đổi so với thiết kế ban đầu và mức độ phù hợp đề cương

| Thay đổi | Lý do | Phù hợp đề cương? | Cần ghi trong luận văn |
|---|---|---|---|
| Luân phiên kẻ tấn công BOLA qua 3 tài khoản (`CRAPI_ATTACKER_POOL`) | Tránh đường tắt entity, đề cương yêu cầu kiểm tra shortcut learning (mục 6 bước 4: biến thể chưa thấy và đối chứng âm); phạm vi `same-user` là phép kiểm nhóm tự thêm | Có, thực hiện đúng yêu cầu | Nêu lỗi đợt 1 và vì sao thu lại |
| Dời 90% nhiễu N2 sang `victim01..15`, chỉ 10% còn ở tài khoản tấn công (`N2_ATTACKER_PCT`, 30/10) | Khúc `c0001` cho thấy 98% cửa sổ của tài khoản tấn công chạm N2, làm BOLA bị pha loãng (§9.5) | Có: chỉ đổi cách sinh dữ liệu (bước 3 không quy định tài khoản) | Nêu là bản sửa đổi sau khi thấy dữ liệu `c0001`; giữ `results/real/` làm bằng chứng |
| `BOLA_WEIGHT=3` | Cần ≥100 lượt tấn công độc lập trong 150 giờ | Có (chỉ tiêu dữ liệu) | Nêu tỉ lệ BOLA trong bộ dữ liệu |
| Cửa sổ 5 phút trượt 1 phút, nhãn ngoại tuyến theo (thực thể, khoảng thời gian) | Đúng mục 6 bước 2 | Có | — |
| Đặc trưng "mới" tính nhân quả; gán user cho cả JWT | Tránh rò rỉ tương lai, sửa mất nhãn BOLA | Có | Mô tả trong phần đặc trưng |
| Recall theo cửa sổ 5 phút tại FPR 1% là tiêu chí chính (recall theo lượt chỉ bổ sung) | Hai tài liệu mâu thuẫn, lấy đề cương làm chuẩn | Có | Nêu rõ đã thống nhất |
| Thêm metric `detection_delay` vào `ml/evaluate.py` rồi đóng băng lại | Recall theo lượt dễ cao theo cấu trúc | Chặt hơn đề cương (thêm, không bớt) | Nêu rõ đóng băng lại trước khi xem kết quả thật |
| Tiêu chí nhịp BOLA đổi sang IQR | Phép đo cũ bị nhiễu bởi N1 | Không có trong đề cương, đổi **sau khi thấy FAIL** | Phải nêu rõ, không giấu |
| Sửa `${RESULTS_ROUND}` trong gate cộng dồn; quy tắc dừng theo tỉ lệ aborted (ngưỡng tối thiểu 5 lượt) | Lỗi vận hành, không đổi phương pháp | Không liên quan | — |

Chưa có thay đổi nào chạm vào định nghĩa nhóm A/B, mô hình, ngưỡng hay cách chia train/holdout.

---

## 5. Hiện trạng hệ thống đã làm được gì

### 5.1 Hạ tầng Zero Trust (Giai đoạn A — hoàn thành)

- Triển khai trên OpenStack (Keycloak, crapi-identity, PostgreSQL, OPA cross-cloud) và AWS
  (Traefik mTLS client với Device CA, WAF ModSecurity/CRS DetectionOnly, BFF, crapi-web,
  community, workshop, OPA), nối bằng WireGuard, dựng lại được bằng Terraform + Ansible + K3s.
- SPIFFE/SPIRE (trust domain `ztlab.local`, SVID X.509 TTL 1 giờ, tự gia hạn), Istio
  (PeerAuthentication STRICT, AuthorizationPolicy CUSTOM gọi OPA ext_authz fail-closed),
  Gatekeeper, Keycloak OIDC/PKCE với step-up OTP.
- PLG Stack (Promtail, Loki, Grafana, Prometheus) và `incident-analyzer` (gói bằng chứng,
  chấm điểm ưu tiên, chỉ thông báo, không tự thực thi).
- Kịch bản tấn công thật xác nhận mã từ chối đúng điểm thực thi: lateral movement, BFLA,
  step-up, access denied, brute force; đối chứng BOLA (WAF không phát hiện) và SQLi (CRS phát hiện);
  chaos test OPA và SPIRE failover.

### 5.2 Đối chiếu với chỉ tiêu đề cương

| Chỉ tiêu | Trạng thái |
|---|---|
| 100% lời gọi nội bộ qua mTLS + PDP; BFLA, lateral movement, thiết bị không đạt posture bị chặn | Đạt theo kiểm toán thực thi (Giai đoạn A). |
| ≥150 giờ nền | **Đang tạm dừng** (6,17/150 giờ thật; 7,8 giờ thử không tính; 51,3 giờ cũ bị loại). Lý do dừng: §6.1. |
| ≥100 lượt tấn công độc lập | **Đang tạm dừng**; đã có 7 lượt BOLA hợp lệ (khúc `c0001`), ngoại suy khoảng 170 lượt cho 150 giờ nếu thu liên tục. |
| Recall A+B ≥0,80 tại FPR 1%, vượt baseline và A | **Chưa có kết quả trên dữ liệu thật.** Gate4 (dữ liệu nhỏ) cho recall 0,92 nhưng A+B không vượt A. |
| Recall ≥70% trên biến thể chưa thấy; đối chứng âm | **Chưa đánh giá được** (thiếu mẫu); cần kiểm tra khi có dữ liệu thật. |
| Phép đo ablation nhóm A so với A+B | Đã có khung trong `evaluate.py`; kết quả thật chưa có. |
| Độ trễ phụ trội ≤20 ms p99 | **Một phần**: PDP đạt (p99 4,37 ms AWS, 1,45 ms OpenStack, cận dưới của ext_authz); overhead đầu-cuối chưa chứng minh (H6). Nguyên nhân đuôi đã xác định: 0,66% mẫu ≥100 ms trùng lần OPA tải lại JWKS cross-cloud từ Keycloak. |
| Dịch vụ chấm điểm shadow mode, song song | `ml/score.py` đã viết; chưa chạy với mô hình thật. |
| Cảnh báo kèm bằng chứng | `incident-analyzer` hoạt động với luật Grafana; **cảnh báo do ML chưa nối** (`score.py --post` còn tạm). |

### 5.3 Hạn chế đã biết (không phải lỗi cần sửa ngay)

- **SPIFFE federation**: hệ thống dùng một trust domain chung; theo README, OPA cross-cloud
  không nhận được danh tính nguồn của request từ AWS. Đề cương không yêu cầu federation. Cần
  kiểm tra `xcloud_ratio` và `n_xcloud_pair_new` có dữ liệu thật ở lưu lượng cross-cloud
  không. Ghi vào mục hạn chế; không thay đổi vì rủi ro làm hỏng trạng thái đã đóng băng.
- Chưa tích hợp chứng thực sức khỏe thiết bị từ EDR (tenet 4 của NIST); L4 NetworkPolicy
  không biểu diễn được ràng buộc "dịch vụ nào gọi dịch vụ nào" trong cùng namespace (đã
  ghi trong `PHAT-HIEN-PHAN-DOAN-L4.md`).

---

## 6. Tình trạng thu thật hiện tại (2026-10-29)

| Hạng mục | Giá trị |
|---|---|
| Thời điểm bắt đầu | 2026-10-29T13:07Z |
| Phiên chạy | tmux phiên `real`, chạy nền, không phụ thuộc terminal đăng nhập |
| Lệnh | `RESULTS_ROUND=real TARGET_HOURS=150 bash tests/phaseb_collect_loop.sh` (khúc 370 phút mặc định) |
| Log | `~/real_collect.log` |
| Kết quả | `results/real/` (đóng băng: `results/real/FROZEN.sha256`) |
| Sổ chạy | `tests/runs.jsonl` mới (trống lúc bắt đầu); sổ thử được lưu ở `tests/runs.archive-trial-202610291307.jsonl` |
| Dữ liệu cũ | **Không xóa**: `results/phaseb` (đợt lỗi, dùng làm bằng chứng cho lập luận "vì sao phải thu lại"), `results/final` (đợt thử), `results/gate*`. Tổng chưa tới 500 MB. |
| Tình trạng lúc lập báo cáo | Preflight đã qua; khúc đầu đã bắt đầu, log chỉ có thông báo bình thường (coupon `TRAC075` cạn, xe rỗng của user không phải nạn nhân). |

Quy tắc dừng tự động của vòng thu: tỉ lệ aborted > 20% trong một khúc (khi có ≥5 lượt),
khúc bị `low_quality`, `bff=0`, hoặc chuỗi gap liên tiếp. Đợt chạy ngày 28/10 từng dừng ở
khúc 1 vì tỉ lệ aborted (1/2 lượt); logic hiện tại có ngưỡng tối thiểu 5 lượt nên không
còn dừng nhầm kiểu đó, nhưng chưa được kiểm chứng trong một khúc 370 phút thật.

### 6.1 Cập nhật 2026-10-30: vòng thu dừng lúc 02:12Z

**Kết quả đối chiếu thực trạng với đề cương (đo lúc 10:14Z ngày 30/10)**

| Chỉ tiêu đề cương | Hiện tại | Nhận xét |
|---|---|---|
| ≥150 giờ nền | **6,17 giờ** hợp lệ (1 khúc valid `c0001`, 13:10Z 29/10 → 19:20Z) | Còn thiếu khoảng 144 giờ, tức ít nhất 6 ngày chạy liên tục. |
| ≥100 lượt tấn công độc lập | Khúc valid: 17 lượt tấn công thành công, trong đó 7 BOLA (testuser01 ×3, testuser02 ×2, merchant01 ×2; 4 train, 3 holdout) | Tốc độ đủ nếu thu liên tục: ngoại suy khoảng 400 lượt, khoảng 170 BOLA trong 150 giờ. |
| Cửa sổ 5 phút, trượt 1 phút, nhãn ngoại tuyến | Khớp thiết kế | Chưa kiểm tra chất lượng nhãn trên `features_w300.csv.gz` của khúc 1. |
| Tách train/holdout theo nhịp | Khớp (`policy/variant-split.yaml`, khóa) | — |
| Tránh đường tắt entity | Đã luân phiên 3 tài khoản kẻ tấn công | Cần xác nhận lại khi có dữ liệu `same-user`. |

**Khúc `c0002` (20:00Z 29/10 → 02:11Z 30/10) bị đánh `gap`, giờ hợp lệ = 0.** Trong khúc này có
16 lượt tấn công thành công và 39 lượt aborted (37 lượt do "nền N1 đã tắt"). Hai họ thiếu hụt
ở cả hai khúc: `large_response` bị abort vì exfil cộng dồn chỉ khoảng 461 KB (cần > 1 MB), và
`lateral_movement` chưa xác nhận có sinh cửa sổ attack (vấn đề mở từ gate4).

**Chuỗi sự kiện dẫn đến dừng**

| Giờ (Z) | Sự kiện |
|---|---|
| ~01:45:42 | Phiên SSH của đường hầm tới Kubernetes API của AWS (`k8s-tunnel.sh`, cổng local 6444) chết: `Timeout, server 10.10.1.10 not responding`. |
| 01:45 trở đi | Mọi lần dựng lại đều lỗi `Connection timed out during banner exchange` (TCP mở nhưng SSH không trả banner), về sau là timeout cả cổng 22. |
| 01:45 → 02:01 | Các port-forward tới AWS (BFF/Ingress `18444`, Loki `13100`) chết theo. Non-200 của N1 lên 42,08% (2374/5642). |
| 02:01 | N1 tự dừng khúc theo quy tắc non-200 > 1%. Khúc N1 tổng kết BẨN (8,11% non-200). |
| 02:05 | Các lượt tấn công tiếp theo bị abort: "nền N1 đã tắt — lượt KHÔNG chạy (§B1f)". |
| 02:11 | `c0002` kết thúc. Hậu kiểm Loki gặp `Connection refused` 3 lần, nên đánh `gap`. |
| 02:12 | Preflight của vòng thu fail ở BFF mTLS, vòng thu dừng chờ người can thiệp. |

**Nguyên nhân trực tiếp:** bastion AWS `13.229.180.41` không còn truy cập được từ VM thu dữ liệu.
Lúc kiểm tra (10:18Z), cổng 22 và 443 đều timeout, ping mất 100% gói, trong khi internet của VM
bình thường (`https://aws.amazon.com` trả 200, IP công khai VM là `34.135.113.119`). Vòng tự
thử lại của `k8s-tunnel.sh` (mỗi 15 giây) thất bại liên tục từ 01:45Z đến nay.

**Nguyên nhân gốc: CHƯA XÁC ĐỊNH.** VM không có AWS credentials nên không xem được trạng thái
EC2. Các khả năng chưa phân biệt được:
1. Bastion hoặc node AWS bị stop, treo hoặc terminate. Nếu bị stop rồi bật lại mà không có
   Elastic IP thì IP công khai đổi, và `ansible/inventory/hosts.yml` còn IP cũ.
2. Security group hoặc route bị đổi. (`admin_ip` mặc định `0.0.0.0/0` trong `variables.tf`; chưa
   thấy file `terraform.tfvars` thật nên chưa loại trừ hoàn toàn.)
3. Vấn đề phía tài khoản AWS.

Lưu ý: `terraform/aws/terraform.tfstate` (sửa lần cuối 27/10 07:18Z) ghi mọi instance là `null`,
trong khi hạ tầng vẫn chạy và thu được log đến 29/10. State này nhiều khả năng đã cũ, chưa xác nhận.

**Cần thông tin từ người vận hành:** trạng thái EC2 của bastion và gateway ở `ap-southeast-1`
(running / stopped / terminated) và public IP hiện tại.

**Hành động tiếp theo**
1. Xem AWS Console. Nếu chỉ bị stop thì start lại, cập nhật IP mới vào `ansible/inventory/hosts.yml`
   rồi chạy `bash scripts/k8s-tunnel.sh up all` và `bash scripts/open-admin-uis.sh`.
2. Nếu bị terminate thì phải dựng lại hạ tầng AWS; khi đó chốt cách xử lý dữ liệu đã thu.
3. Quyết định về `c0002`: sổ cái append-only nên không sửa được. Phần 20:00Z → ~01:45Z có thể vẫn
   tốt (non-200 của N1 còn 0–0,3% đến giờ cuối trước khi hỏng). Chưa kiểm chứng; cần truy vấn Loki
   thủ công trước khi quyết định ghi nhận hay bỏ.
4. Khởi động lại vòng thu trong tmux `real`, chạy `crapi_preflight`, theo dõi `gap liên tiếp`.
5. Cân nhắc cảnh báo sớm: log `/tmp/ztlab-pf.log` đã phình tới 48 MB toàn dòng lỗi lặp lại vì vòng
   thử lại không có lùi dần (backoff); vòng thu không có cơ chế báo ngoài khi đường hầm chết.

---

## 7. Kế hoạch tiếp theo

### 7.1 Trong lúc thu (khoảng 25 khúc, vài ngày liên tục)

1. Xem `~/real_collect.log` sau 2–3 giờ đầu và sau mỗi khúc đóng; xác nhận khúc ở trạng thái
   `valid`, tỉ lệ aborted dưới 20%, `non200_pct` thấp (khúc 2 của đợt thử có 1,33%, chưa rõ
   nguyên nhân).
2. Theo dõi số lượt BOLA theo từng tài khoản trong pool và phân bố theo thời gian: gate4
   cho thấy lượt BOLA tập trung vào vài khúc sẽ làm train chỉ có vài lượt dương.
3. Không sửa mã `ml/*` và `policy/variant-split.yaml` trong khi thu (đã đóng băng).
   Nếu bắt buộc phải sửa, ghi lại và đóng băng lại, nêu rõ trong báo cáo.

### 7.2 Sau khi thu (GD4: 11/2026 tuần 4 – 12/2026 tuần 3)

1. **Xem số mẫu dương của phạm vi `same-user` trước khi đọc bất kỳ con số recall nào.**
   Đây là phép kiểm đường tắt do nhóm tự thêm (đề cương chỉ yêu cầu biến thể chưa thấy và đối chứng âm) và đã không đủ mẫu ở bộ dữ liệu cũ.
2. Chạy `ml/features_v2.py` trên toàn bộ khúc, rồi `ml/evaluate.py` với 3 cấu hình
   (baseline / A / A+B); báo cáo PR-AUC, recall tại FPR 1% theo cửa sổ 5 phút, bootstrap CI,
   đối chứng âm, biến thể chưa thấy, độ trễ phát hiện; SHAP (đề cương yêu cầu; `evaluate.py` đã có, tính bằng
   `pred_contribs` của XGBoost ở `ml/evaluate.py:159`, chưa chạy trên dữ liệu thật).
3. **Quyết định về nhóm B với giảng viên hướng dẫn** (khuyến nghị của gate4): giữ nguyên
   định nghĩa nhóm B theo đề cương và báo cáo trung thực kết quả ablation, thay vì chỉnh đặc
   trưng theo kết quả. Nếu muốn thay đổi định nghĩa A/B thì phải hỏi giảng viên, ghi rõ là
   bản sửa đổi và đóng băng trước khi sinh dữ liệu mới.
4. Điều tra `xcloud_ratio` (AUC 0,76 ở gate4): tín hiệu BOLA thật hay hệ quả định tuyến
   giữa hai cloud; liên quan trực tiếp đến hạn chế SPIFFE federation.
5. **Đo lại overhead đầu-cuối ≤20 ms p99** trong một cửa sổ sạch không có tấn công
   (`tests/perf_overhead.py`). Nếu vẫn không chứng minh được thì ghi trung thực: PDP đạt,
   đầu-cuối chưa chứng minh.
6. Đo đóng góp riêng của độ trễ cross-cloud và báo cáo riêng như đề cương yêu cầu.
7. Điều tra các vấn đề mở của gate4: 54% sự kiện OPA thiếu user, họ `lateral_movement`
   không sinh cửa sổ attack.

### 7.3 GD5 (12/2026 tuần 4 – 01/2027)

1. Chạy `ml/score.py` ở shadow mode với mô hình A+B đã đóng gói (`evaluate.py --save-model`)
   để đo false positive thực tế.
2. Nối cảnh báo ML vào `incident-analyzer`: cần thêm endpoint tạo evidence cho cảnh báo do
   ML phát hiện (đang là bản tạm với `--post`).
3. Tổng hợp kết quả, viết báo cáo khóa luận, chuẩn bị demo và bảo vệ. Báo cáo phải ghi
   minh bạch: đợt thu đầu bị loại và lý do; tiêu chí nhịp đổi sang IQR sau khi thấy FAIL;
   đóng băng lại mã đánh giá do thêm metric độ trễ phát hiện; các hạn chế (§5.3).

---

## 8. Rủi ro và điểm cần trung thực trong luận văn

| Rủi ro | Mức | Ghi chú |
|---|---|---|
| Nhóm B không vượt nhóm A (kịch bản gate4) | Cao | Là luận điểm trung tâm của đề tài. Kết quả âm vẫn là kết quả hợp lệ nếu báo cáo trung thực và phân tích nguyên nhân (BOLA hợp lệ về mặt phương thức nên PDP không đổi hành vi). |
| Baseline `n_obj_new` quá mạnh | Cao | Gate4: PR-AUC 0,967 ngang A+B. Cần đánh giá lại trên dữ liệu thật ở phạm vi `same-user`. |
| Phạm vi `same-user` thiếu mẫu | Cao | Đã luân phiên kẻ tấn công để khắc phục; cần xác nhận khi có dữ liệu. |
| Lỗi vận hành giữa đợt dài (gap, aborted, WireGuard đứt) | Trung bình | Đã có quy tắc dừng; đợt đầu từng mất khúc 8, 10–15. |
| Overhead ≤20 ms p99 đầu-cuối | Trung bình | Chưa chứng minh; nên chuẩn bị phương án báo cáo trung thực. |
| Tiêu chí đổi sau khi thấy kết quả (nhịp IQR) và đóng băng lại mã đánh giá | Thấp nếu ghi rõ | Phải nêu trong báo cáo khóa luận. |
| Mất đường hầm tới AWS giữa đợt thu (30/10 01:45Z), nguyên nhân gốc chưa rõ | Cao | Đã mất khoảng 8 giờ idle và khúc `c0002`. Hạn 01/01/2027 còn chặt: cần khoảng 144 giờ liên tục. §6.1. |
| Tài khoản kẻ tấn công bị trộn với nhiễu N2, tín hiệu BOLA yếu trong đặc trưng (§9) | Cao | Có thể làm kết quả A và A+B đều thấp vì cách dựng dữ liệu, không phải vì ý tưởng sai. Cần điều tra trước khi thu tiếp. |
| Thu thiếu hụt họ `large_response` và `lateral_movement` | Thấp | Không phải mục tiêu ML, nhưng bộ dữ liệu sẽ thiếu hai họ này. |
| Chưa push và chưa review commit | Thấp | Hai commit trên nhánh `feat/phase-c-freeze-gate2`, chưa push, chưa merge vào `master`. |

---

## 9. Kiểm tra dữ liệu thu thật (khúc `c0001`) — có lỗi gì không

Phạm vi: khúc `c0001-20261029T131035` (13:10:37Z → 19:20:38Z 29/10, 6,167 giờ, status `valid`) và
sổ chạy `tests/runs.jsonl`. Khúc `c0002` không được xuất ra (đánh `gap`) nên không có để kiểm.
Cách làm: đọc các file trong `results/real/`, chạy `ml/features_v2.py build` (chỉ đọc, ghi ra
thư mục tạm, **không đụng mã đóng băng và không đổi file nào trong repo**) rồi thống kê bảng
đặc trưng 5 phút/1 phút. Toàn bộ số dưới đây là **số đo trên một khúc**; chỗ nào là suy luận thì
ghi "suy luận".

### 9.1 Phần dữ liệu tốt

| Hạng mục | Kết quả |
|---|---|
| Liên tục log | Hậu kiểm Loki: không có gap; 2221/2220 bucket 10 giây có dữ liệu ở cả AWS lẫn OpenStack. |
| Nền N1 | 29.557 request, chỉ 16 lỗi (đều HTTP 400, 0,054%), không có mã `000`. |
| Số sự kiện | 431.541 Envoy, 234.263 OPA, 2.983 BFF → 668.787 sự kiện vào bảng đặc trưng. |
| Bảng đặc trưng v2 | 10.674 dòng (1.821 dòng của người dùng, 8.853 của workload), không có dòng trùng khóa (thực thể, thời điểm), không có dòng `n_req = 0`, không có giá trị thiếu ở cột đặc trưng. |
| Nhãn | benign 9.576; benign_noise 862; attack 195; attack_idle 41. |
| Mỗi lượt BOLA đều sinh nhãn | 7/7 lượt BOLA có ít nhất 1 cửa sổ attack. Tổng 78 cửa sổ BOLA: train 20 (4 lượt × 5), holdout 58 (3 lượt: 10, 15, 33). |
| Xoay vòng kẻ tấn công | testuser01 ×3, testuser02 ×2, merchant01 ×2 trong khúc; cả ba có cửa sổ attack (testuser01 có 25, testuser02 15, merchant01 38 cửa sổ BOLA ở phạm vi người dùng). |
| Họ tấn công khác | bfla 35, brute_force 34, access_denied_spike 36, large_response 6, privilege_escalation 6 cửa sổ attack. |
| Cảnh báo bằng chứng | `incident-analyzer` sinh evidence cho Kịch bản 6 (privilege escalation) lúc 14:39Z và 22:01Z, có gửi mail. |

### 9.2 Vấn đề tìm thấy (xếp theo mức nghiêm trọng)

| # | Mức | Vấn đề | Bằng chứng | Gợi ý |
|---|---|---|---|---|
| 1 | **Cao** | **Tín hiệu BOLA yếu trong đặc trưng nhóm A.** `n_obj_new` có AUC đơn lẻ 0,512 (0,615 ở `same-user`); gate4 là 0,978. | 78 cửa sổ dương, 1.585 âm (người dùng); 78/882 (`same-user`). | **Đã điều tra, xem §9.5: nguyên nhân là request BOLA chỉ chiếm 1–24% sự kiện trong cửa sổ dương, phần còn lại là N1/N2 cùng tài khoản.** |
| 2 | **Cao** | **Tài khoản kẻ tấn công gần như không có cửa sổ `benign`.** testuser01: attack 142, benign 5, noise 199; testuser02: attack 15, benign 3, noise 345; merchant01: attack 38, benign 12, noise 318. | Cửa sổ `benign` thật nằm ở user khác (stepup-demo, victim01…14). | **Đã điều tra, xem §9.5: 97,8–98,6% cửa sổ có sự kiện của 3 tài khoản này chạm ít nhất một lượt N2 nên bị gán `benign_noise`.** |
| 3 | **Cao** | **Đặc trưng nhóm B của cửa sổ BOLA bị nhiễu N2 trộn vào.** 96,2% cửa sổ BOLA có `deny_count > 0`, `posture_bad` trung bình 0,462, y hệt cửa sổ nhiễu (95,8%; 0,463), trong khi BOLA lẽ ra được PDP cho phép. | `deny_count` BOLA 23,4 / nhiễu 28,6 / benign 0. | **Đã điều tra, xem §9.5: cùng gốc với mục 1–2 (cửa sổ gộp mọi request của tài khoản).** |
| 4 | ~~Trung bình~~ Không phải lỗi | **Nhận dạng user từ JWT bằng 0%** (cookie 48,5%, JWT 0,0%, không gán được 51,5%). | Mẫu OPA: mọi sự kiện có JWT đều có cookie nên cookie được dùng trước; 47% sự kiện không có cả hai là các hop dịch vụ-với-dịch vụ không mang user. | **Đã điều tra: không phải lỗi, mã gán user đúng.** Chỉ cần mô tả đúng trong luận văn. |
| 5 | Trung bình | **Phân bố cửa sổ dương lệch về holdout.** Train 20 cửa sổ (burst, 5 mỗi lượt), holdout 58 (slow-drip). | Mục 9.1. | Với 150 giờ sẽ ổn nếu thu đủ; nếu chỉ vài chục giờ thì train quá ít dương. Chia train/holdout theo burst/slowdrip là thiết kế có chủ đích (biến thể chưa thấy). |
| 6 | Trung bình | **`lateral_movement` vẫn không sinh cửa sổ attack.** Chỉ có `attack_idle` (3 ở cửa sổ 60 s, 2 ở 300 s, 2 ở 600 s). | `featurize_meta.json`; bảng v2 không có dòng `lateral_movement`. | Vấn đề mở từ gate4, ngoài phạm vi ML (chỉ họ `bola` là mục tiêu). |
| 7 | Thấp | **Chỉ số `non200_pct` 1,32% của khúc cao hơn ngưỡng 1% nhưng khúc vẫn `valid`.** Đây là non-200 tính trên toàn bộ Envoy (gồm cả 403/401 do tấn công và nhiễu cố ý), không phải của N1. N1 riêng chỉ 0,054%. | `end` của `c0001` trong `tests/runs.jsonl`: 5.702/431.907. | Không phải lỗi dữ liệu, nhưng tên chỉ số dễ gây hiểu lầm. Nên ghi rõ trong luận văn hai chỉ số khác nhau. |
| 8 | Thấp | **Số đếm Envoy hơi lệch giữa hai nơi:** 431.541 (`export_counts.json`) so với 431.907 (`quality.envoy_total`). | Chênh 366 sự kiện (0,08%). | Có thể do thời điểm truy vấn khác nhau (suy luận); chưa kiểm chứng. |
| 9 | Thấp | **`hist_sec` âm ở 2.595 dòng** (24% bảng), nhỏ nhất −293 s. | Bảng v2. | Chưa rõ định nghĩa; nếu `hist_sec` không dùng làm đặc trưng thì không ảnh hưởng. Cần kiểm tra trước khi đọc kết quả. |
| 10 | Thấp | **File `chunk1_checkpoint.log` bị ghi đè và mang tên sai.** Log lúc 00:31Z (elapsed 4,5 giờ) thực ra là kiểm tra của `c0002`; kiểm tra của `c0001` (khoảng 17:40Z) đã bị mất. | `tests/phaseb_chunk_workload.sh:69` ghi cứng tên file trong thư mục chung `results/real/`. | Sửa tên file theo `chunk_id` cho các khúc sau; khúc `c0001` không còn bằng chứng checkpoint 4h30. |
| 11 | Thấp | **Mỗi khúc có đúng 16 lỗi HTTP 400 của N1,** đều là `POST /workshop/api/shop/orders` hoặc `apply_coupon`, rơi vào đầu khúc. | `n1_*.requests.tsv`, cả hai khúc. | Khớp ghi chú "coupon `TRAC075` cạn". Ảnh hưởng không đáng kể (0,05%). |

### 9.3 Dữ liệu `c0002` và nguy cơ mất dữ liệu

`c0002` (20:00Z 29/10 → 02:11Z 30/10) **chưa được xuất ra** khỏi Loki vì hậu kiểm thất bại; muốn xuất
phải qua đường hầm tới Loki ở AWS, hiện đang chết (bastion không truy cập được tới 12:07Z). Cấu
hình Loki đặt `retention_period: 720h` (30 ngày, `plg-stack/loki/loki-config.yml:46`) nên dữ liệu
còn nguyên đến khoảng cuối tháng 11 **với điều kiện** nút Loki còn sống và không bị dựng lại. Nếu
hạ tầng AWS bị terminate thì log của `c0002` mất cùng (suy luận, chưa xác nhận).

Ngoài ra `results/real/` hiện chỉ có `c0001` ở dạng đã xuất (92 MB trên VM); ổ đĩa VM còn 60 GB
trống nên chưa có áp lực dung lượng.

### 9.4 Kết luận ngắn

1. **Hạ tầng thu và nhãn vận hành tốt** trong 6,17 giờ: không gap, N1 sạch, mọi lượt BOLA đều sinh nhãn.
2. **Chưa nên tiếp tục thu 144 giờ nữa mà không xem lại mục 1–3 ở §9.2.** Nếu thiết kế (tài khoản
   tấn công trùng tài khoản nhiễu) làm mất tín hiệu BOLA thì thu thêm 144 giờ cũng chỉ cho cùng
   vấn đề. Đây là điểm cần hỏi giảng viên: đổi thiết kế thu sau khi đã thấy dữ liệu phải được
   ghi là bản sửa đổi.
3. Việc cần làm (cập nhật theo §9.5): (a) chốt phương án sửa thiết kế thu với giảng viên, khuyến nghị
   phương án A; (b) sửa script thu và đóng băng lại; (c) khôi phục đường hầm AWS (§6.1) và xuất
   `c0002` nếu hạ tầng còn; (d) khởi động lại vòng thu. Mục 1–3 đã xác định nguyên nhân (§9.5).
4. Mục 4 không phải lỗi; các mục 5–11 không chặn việc thu.


### 9.5 Kết quả điều tra mục 1–4 (30/10, chỉ đọc, không sửa repo)

**Nguyên nhân gốc của mục 1–3 đã xác định, gồm hai thứ cộng lại:**

1. **Cách chọn tài khoản khi thu.** `tests/crapi_noise_n2.sh:35` đặt mặc định
   `N2_USER_POOL=${CRAPI_ATTACKER_POOL[*]}`, tức nhiễu N2 chạy trên **đúng 3 tài khoản** đang
   được dùng để tấn công BOLA (testuser01, testuser02, merchant01). N1 cũng dùng các tài khoản này
   cho vai buyer/viewer/mechanic (`tests/crapi_load_n1.sh:230-250`).
2. **Cách gán nhãn và gom đặc trưng.** `ml/features_v2.py:278` (`label_window`): cửa sổ 5 phút của một
   thực thể được gán `benign_noise` nếu **chỉ cần chồng thời gian** với một lượt N2 của thực thể đó,
   dù cửa sổ còn chứa request N1. Đặc trưng thì gộp **mọi** request của thực thể trong cửa sổ.

**Số đo (khúc `c0001`, 7 lượt BOLA):**

| Lượt | Thời lượng | Cửa sổ dương | Request BOLA / tổng request trong cửa sổ (trung bình) | Số lượt N2 chạm cửa sổ | Số đối tượng: tất cả / chỉ BOLA |
|---|---|---|---|---|---|
| testuser01 burst_lo | 32 s | 2 | 2% | 4,5 | 14,0 / 2,0 |
| testuser02 slowdrip_lo | 820 s | 6 | 1% | 3,7 | 10,2 / 1,0 |
| merchant01 burst_lo3 | 32 s | 2 | 3% | 2,0 | 12,0 / 3,0 |
| testuser01 slowdrip_lo3 | 1.183 s | 12 | 23% | 1,8 | 2,4 / 1,0 |
| testuser02 burst_hi8 | 68 s | 2 | 12% | 2,0 | 13,5 / 8,0 |
| merchant01 slowdrip_hi8 | 1.805 s | 30 | 5% | 3,9 | 8,3 / 1,2 |
| testuser01 burst_hi | 66 s | 2 | 24% | 3,0 | 11,0 / 10,0 |

(Số sự kiện lấy từ cả hai luồng Envoy và OPA nên đếm gần gấp đôi, nhưng tỉ lệ vẫn đúng vì
request BOLA cũng được đếm cả hai luồng.)

Tỉ lệ cửa sổ có sự kiện mà chồng với ít nhất một lượt N2: testuser01 97,8%, testuser02 98,6%,
merchant01 97,8%. Vì vậy hầu như mọi cửa sổ của ba tài khoản này đều thành `benign_noise`,
trừ khi là cửa sổ `attack`.

**Hệ quả cho luận văn:**
- BOLA bị "pha loãng": một lượt chỉ chạm 1–10 đối tượng, trong khi cửa sổ chứa 8–14 đối tượng
  do N1/N2 tạo ra. `n_obj_new` và `frac_obj_new` vì thế không tách được BOLA, và đó là lý do AUC
  tụt từ 0,978 (gate4) xuống 0,51. Gate4 chạy ngắn, ít nền hơn nên chưa bị pha loãng như vậy.
- Nhóm B bị pha loãng giống hệt (deny và posture do N2 sinh ra), nên kết quả ablation A so với A+B
  trên bộ này **không nói được gì về bản chất BOLA**, chỉ phản ánh cách dựng dữ liệu.
- Mục 4 (JWT) **không phải lỗi**: mọi sự kiện OPA có JWT đều có cả cookie nên cookie được dùng
  trước; 47% sự kiện không có user là các hop dịch vụ-với-dịch vụ.

**Các phương án sửa** (đều đổi thiết kế nên cần giảng viên đồng ý và đóng băng lại; chưa làm gì):

| Phương án | Sửa ở đâu | Ưu | Nhược |
|---|---|---|---|
| A. Dời nhiễu N2 sang nhóm tài khoản rộng hơn (không dùng 3 tài khoản tấn công); **tài khoản tấn công vẫn chạy N1 lành tính** để mỗi tài khoản có cả cửa sổ `benign` lẫn `attack` | `tests/crapi_noise_n2.sh` (`N2_USER_POOL`), `tests/crapi_load_n1.sh` | Gỡ phần nhiễu N2 trộn vào cửa sổ BOLA; tài khoản tấn công có `benign` thật; không tạo đường tắt entity | Phải thu lại từ đầu (c0001 không dùng được cho đánh giá); nhưng mới mất 6 giờ |
| B. Giữ tài khoản, đổi cách gán nhãn/đặc trưng: chỉ tính request thuộc luồng (BOLA / N2 / N1) | `ml/features_v2.py` | Không thu lại | Nhãn theo luồng cần marker riêng, dễ rò rỉ nhãn (đề cương cấm); khó bảo vệ trước hội đồng |
| C. Giữ nguyên, báo cáo trung thực là bị pha loãng | Không sửa | Nhanh | Rất có thể không đạt chỉ tiêu A+B recall ≥ 0,80 |

Lưu ý quan trọng khi làm A: **không được để tài khoản tấn công chỉ chạy tấn công**, vì khi đó "là tài khoản tấn công" trở thành đường tắt entity hoàn hảo, đúng loại lỗi của đợt 1. Cũng chưa chắc A đủ cứu tín hiệu: nền N1 của cùng tài khoản vẫn pha loãng một phần, phải thử trên một khúc ngắn trước khi thu dài.

Đối chiếu đề cương (đã đọc lại toàn văn): mục 6 bước 2 quy định khoảng 5 phút xét "hành vi của một thực thể" và nhãn dương khi chứa ≥1 lời gọi của lượt tấn công; bước 3 chỉ yêu cầu nền lành tính, kịch bản khác thường và BOLA chuẩn, không quy định tài khoản. Vì vậy A chỉ đổi cách sinh dữ liệu, còn B đổi định nghĩa đặc trưng và nhãn đã khóa nên lệch đề cương.

Khuyến nghị: **phương án A (bản chỉnh ở trên)**, và làm **trước khi** khôi phục AWS để khi hạ tầng lên là thu ngay đúng
thiết kế (mất 6 giờ dữ liệu là rẻ so với thu 144 giờ sai thiết kế). Nên hỏi giảng viên trước khi đổi.

### 9.6 Đã sửa (30/10): phương án A, bản chỉnh

**File đổi:** `tests/crapi_noise_n2.sh` (chỉ file này; `ml/*` và `policy/variant-split.yaml` không đụng nên
`FROZEN.sha256` không cần đóng băng lại). Đã kiểm cú pháp `bash -n` và kiểm hàm chọn user độc lập
(20.000 lần chọn).

**Thay đổi:** trước đây mọi phiên N2 rơi vào 3 tài khoản tấn công. Nay mỗi phiên N2 chọn:
- `N2_ATTACKER_PCT` % (mặc định **10**) → một trong 3 tài khoản tấn công;
- phần còn lại (90%) → `victim01..15` (đều là `crapi-user`, đã đăng nhập được trong N1).

Có thể ghi đè bằng biến môi trường `N2_ATTACKER_PCT`, `N2_ATTACKER_POOL`, `N2_OTHER_POOL`, hoặc `N2_USER_POOL`
(ép pool cũ, bỏ qua tỉ lệ).

**Kết quả đo thử hàm chọn:** mỗi tài khoản tấn công nhận khoảng 3,3% phiên N2 (648/676/632 trên 20.000),
mỗi victim khoảng 6%.

**Hiệu quả kỳ vọng (ước tính, chưa đo trên hạ tầng thật):** mỗi tài khoản tấn công có khoảng một phiên
N2 mỗi 15 phút (so với mỗi 90 giây trước đó). Với cửa sổ 5 phút, xác suất một cửa sổ chạm nhiễu khoảng
30% (trước đó 98%), tức khoảng 70% cửa sổ của tài khoản tấn công là `benign`, và cửa sổ BOLA còn nhiễu
N2 xen vào khoảng 30% thay vì gần như mọi cửa sổ.

**Vẫn giữ đúng đề cương:** nền lành tính và kịch bản khác thường vẫn có đủ (mục 6 bước 3); nhãn dương vẫn
là "≥1 lời gọi của lượt tấn công" (bước 2); không đổi nhóm A/B, mô hình, ngưỡng hay cách chia. Nhiễu lành tính
vẫn còn trên tài khoản tấn công nên "tài khoản tấn công" không thành đường tắt entity.

**Chưa giải quyết (cần đo):** nền N1 của cùng tài khoản vẫn pha loãng BOLA. Chỉ biết là có cải thiện sau khi
thu thử.

**Việc còn lại trước khi thu chính thức:**
1. Hỏi giảng viên và ghi vào luận văn là bản sửa đổi (lý do: §9.5).
2. Khôi phục AWS (§6.1).
3. Thu thử một khúc ngắn (khoảng 2–3 giờ) vào `RESULTS_ROUND` mới, chạy lại phần kiểm trong §9.2 và so sánh
   AUC `n_obj_new`, tỉ lệ cửa sổ `benign` của 3 tài khoản tấn công và tỉ lệ request BOLA trong cửa sổ dương.
4. Nếu đạt thì lưu sổ cũ (`tests/runs.jsonl` → `tests/runs.archive-...jsonl`), bắt đầu sổ mới và đóng băng lại
   `results/<round mới>/FROZEN.sha256`, rồi mới chạy 150 giờ. Giữ nguyên `results/real/` (đợt `c0001`) làm
   bằng chứng cho lập luận "vì sao đổi cách chọn tài khoản".

### 9.7 Kiểm tra lại sau khi sửa (30/10): đã hết lỗi chưa, đã đúng đề cương chưa

**Trả lời ngắn: chưa hết lỗi, và đúng đề cương ở mức phương pháp chứ chưa ở mức kết quả.**
Sửa N2 (§9.6) mới gỡ nguyên nhân đã xác định; hiệu quả của nó chưa được đo trên hạ tầng thật.

#### a) Lỗi còn lại nếu khởi động thu ngay

| # | Vấn đề | Mức | Tình trạng |
|---|---|---|---|
| 1 | Đường hầm AWS chết, bastion `13.229.180.41` không truy cập được (đo 12:07Z 30/10), nguyên nhân gốc chưa rõ | **Chặn thu** | Đã đo; để xử lý cuối cùng |
| 2 | Thay đổi N2 chưa chạy trên hạ tầng thật. Chưa biết nhiễu trên `victim01..15` có gặp khóa tài khoản hoặc rate-limit của Keycloak không | **Chặn thu** | Chưa kiểm chứng; cần thu thử 2–3 giờ |
| 3 | Chưa biết nền N1 còn pha loãng BOLA bao nhiêu sau khi gỡ nhiễu N2 | **Chặn thu** | Chưa đo; cần thu thử |
| 4 | Sổ `tests/runs.jsonl` còn lẫn đợt cũ (`c0001` thiết kế cũ, `c0002` gap) | **Chặn thu** | Chưa lưu sổ cũ, chưa đổi `RESULTS_ROUND` |
| 5 | `k8s-tunnel.sh` thử lại không có backoff, không báo ra ngoài; lần trước mất khoảng 8 giờ mới phát hiện | Cao | **Đã sửa 30/10** (§9.8); đã thử logic bằng giả lập, chưa thử trên đường hầm thật |
| 6 | Gate cộng dồn cuối vòng thu mới sửa lỗi `RESULTS_ROUND`, chưa chạy lại; chỉ chạy được một lần | Trung bình | **Đã kiểm lại 30/10** (§9.8): chạy thử trên `c0001` ghi ra thư mục tạm, chạy được; sửa thêm 2 điểm |
| 7 | `chunk1_checkpoint.log` dùng chung cho mọi khúc nên bị ghi đè | Thấp | **Đã sửa 30/10** (§9.8) |
| 8 | `large_response` bị abort mỗi khúc (exfil khoảng 461 KB, cần > 1 MB); `lateral_movement` không sinh cửa sổ attack | Thấp | Ngoài mục tiêu ML; bộ dữ liệu thiếu hai họ này |
| 9 | 16 lỗi HTTP 400 mỗi khúc do coupon `TRAC075` cạn | Thấp | Chỉ 0,05% |

Không có lỗi nào trong số này đã được xác nhận là đã hết. Mục 2 và 3 chỉ biết sau khi thu thử.

#### b) Đối chiếu từng chỉ tiêu mục 7 của đề cương

| Chỉ tiêu đề cương | Trạng thái 30/10 | Đúng đề cương? |
|---|---|---|
| Hạ tầng: 100% lời gọi qua mTLS + PDP; BFLA, lateral, thiết bị không đạt posture bị chặn | Đạt theo kiểm toán Giai đoạn A | Có |
| Dữ liệu: ≥100 lượt tấn công độc lập, ≥150 giờ nền, kèm mã nguồn và định nghĩa đặc trưng | Mới 6,17/150 giờ và 7 lượt BOLA, chưa tính lại theo thiết kế mới | **Chưa đạt**; phương pháp thu khớp |
| Mô hình: A+B recall ≥0,80 tại FPR 1% theo cửa sổ 5 phút; vượt baseline và A, bootstrap CI 95% không chứa 0 | Chưa có kết quả trên dữ liệu thật; gate4 cho thấy A+B không vượt A | **Chưa chứng minh** |
| Độ tin cậy: ≥70% recall trên biến thể chưa thấy; đối chứng âm PR-AUC xấp xỉ base rate | Chưa đánh giá; gate4 đối chứng âm chưa đạt | **Chưa chứng minh** |
| Vận hành: độ trễ phụ trội ≤20 ms ở p99; cross-cloud báo riêng; chấm điểm không nằm trên đường đồng bộ | PDP đạt (p99 4,37 ms AWS, 1,45 ms OpenStack); đầu-cuối chưa chứng minh | **Một phần** |
| Sản phẩm: ma trận kiểm soát, policy Rego, mã nguồn, tài liệu, báo cáo | Có phần lớn; báo cáo khóa luận chưa viết | Một phần |

#### c) Đối chiếu phương pháp mục 6 (đã đọc lại toàn văn đề cương)

| Điều đề cương quy định | Đang làm | Khớp? |
|---|---|---|
| Cửa sổ 5 phút, cập nhật mỗi 1 phút, theo thực thể | Đúng | Có |
| Nhãn dương khi có ≥1 lời gọi của lượt tấn công | Đúng (`label_window`) | Có |
| Nhóm A (HTTP, kèm mã đối tượng), nhóm B (chỉ có ở Zero Trust, cross-cloud) | Đúng | Có |
| Nền lành tính + kịch bản khác thường + BOLA chuẩn OWASP + biến thể thủ công cho test | Đúng; nay nhiễu rải qua nhiều tài khoản hơn | Có |
| XGBoost 3 cấu hình, chia theo thời gian có buffer, PR-AUC và recall tại FPR cố định | Đúng, đã có trong `evaluate.py`, chưa chạy trên dữ liệu thật | Có (chưa có kết quả) |
| Kiểm shortcut learning bằng biến thể chưa thấy và đối chứng âm; SHAP | Đúng, đã có (SHAP bằng `pred_contribs`) | Có |
| Shadow mode, cảnh báo kèm bằng chứng, không tự động thực thi | `score.py` đã viết, chưa chạy với mô hình thật; cảnh báo ML chưa nối `incident-analyzer` | Một phần |

Phép kiểm `same-user` **không** nằm trong đề cương (nhóm tự thêm); đã sửa các chỗ ghi nhầm trong báo cáo.

#### d) Điểm lệch so với đề cương cần ghi trong luận văn
Tiêu chí nhịp BOLA đổi sang IQR sau khi thấy FAIL; đóng băng lại `evaluate.py` sau khi thêm metric `detection_delay`;
đợt thu đầu (51,3 giờ) bị loại vì lỗi đường tắt entity; đợt `c0001` bị loại vì tài khoản tấn công bị trộn với nhiễu
và đã đổi cách chọn tài khoản N2 trước khi thu chính thức. Chi tiết ở §4.5 và §9.6.

#### e) Kết luận
1. **Phương pháp thu bây giờ đúng đề cương**, không có điểm nào đi ngược mục 6.
2. **Chưa thể nói hết lỗi.** Ba chỗ chặn thu (mục 2, 3, 4) và đường hầm AWS (mục 1) còn mở, hai chỗ đầu chỉ biết sau khi thu thử.
3. **Chưa thể nói đạt đề cương về kết quả.** Chỉ tiêu mô hình và độ tin cậy chưa có số thật; nhóm B chưa chứng minh được đóng góp.
   Nếu sau khi thu đủ mà A+B không vượt A, đó vẫn là kết quả hợp lệ nếu báo cáo trung thực và giải thích nguyên nhân.

### 9.8 Đã sửa thêm (30/10): đường hầm, checkpoint, gate cuối

Không đụng `ml/*`, `policy/*`, nhãn, đặc trưng hay mô hình, nên không xung đột đề cương và không cần đóng băng lại.
Chưa commit.

| File | Sửa gì | Đã kiểm gì | Chưa kiểm |
|---|---|---|---|
| `scripts/k8s-tunnel.sh` | Vòng thử lại ssh lùi dần 5 s → ×2 → trần 300 s (reset khi ssh sống ≥60 s); ghi trạng thái ra `/tmp/ztlab-tunnel-<aws\|os>.state` (`UP` hoặc `DOWN since … fails=N`); sau 300 s mất kết nối chạy **một lần** `TUNNEL_ALERT_CMD` (tùy chọn, ví dụ `curl` tới webhook) và một lần khi phục hồi; cắt log quá 10 MiB. Các tham số chỉnh bằng `TUNNEL_BACKOFF_BASE/MAX`, `TUNNEL_ALERT_AFTER`, `TUNNEL_ALERT_CMD`, `TUNNEL_LOG_MAX_BYTES`. | `bash -n`; chạy hàm với ssh giả chết liên tục: thời gian chờ 1, 2, 4, 4, 4, 4 s (cấu hình thử), cảnh báo **đúng một lần** sau ngưỡng, báo phục hồi **đúng một lần**, trạng thái chuyển `DOWN` → `UP`. | Chưa chạy trên đường hầm thật tới AWS (đang chết); chưa thử cắt log quá ngưỡng. |
| `scripts/open-admin-uis.sh` | Vòng `kubectl port-forward` lùi dần 3 s → ×2 → trần 120 s (reset khi sống ≥60 s); cắt log `/tmp/ztlab-pf.log` khi quá 20 MiB. Trước đây cố định 3 s × khoảng 12 cổng làm log phình tới 48 MB. | `bash -n`; chạy đoạn script thật với `kubectl` giả chết ngay: các lần chờ 3, 6, 12 s, không lỗi cú pháp. | Chưa chạy với `kubectl` thật. |
| `tests/phaseb_chunk_workload.sh`, `tests/phaseb_chunk1_checkpoint.sh` | File checkpoint và mốc SVID đặt tên theo thời điểm bắt đầu từng khúc (`checkpoint_<UTC>.log`, `checkpoint_<UTC>_initial_svid_valid_from.txt`), thay cho `chunk1_*` cố định bị ghi đè. | `bash -n` hai file; tên file hai bên cùng công thức. | Chưa chạy một khúc thật (cần hạ tầng). Không có file hay tài liệu nào khác đọc tên cũ. |
| `tests/phaseb_collect_loop.sh` | Gate cộng dồn cuối vòng thu: (1) đọc sổ từ `$RUNS_FILE` thay vì cứng `tests/runs.jsonl` (tham số đã truyền vào nhưng không dùng); (2) nếu không có khúc `valid` nào thì dừng và báo thay vì chạy gate với danh sách rỗng. | `bash -n`; chạy đúng đoạn Python và lệnh `phaseb_gate.py run` trên `c0001` với `RESULTS_ROUND=real`, ghi ra thư mục tạm: chạy hết, xuất `gate_result.json`. | Chưa chạy trọn vòng 150 giờ (không thể). |

**Việc còn lại:** hỏi giảng viên về thay đổi N2 (§9.6), khôi phục AWS (§6.1), thu thử 2–3 giờ vào thư mục kết quả mới,
lưu sổ `tests/runs.jsonl` cũ và đóng băng lại trước khi thu 150 giờ. Mục 1–4 ở §9.7(a) vẫn mở.
