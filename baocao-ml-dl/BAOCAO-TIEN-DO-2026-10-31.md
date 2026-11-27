# BÁO CÁO TIẾN ĐỘ — KHÓA LUẬN ZTA (tính đến 2026-10-31, 06:03 UTC = 13:03 giờ Việt Nam)

Đề tài: Phát hiện tấn công vượt quyền (BOLA) bằng học máy dựa trên nhật ký danh tính và ủy quyền của hạ tầng
Zero Trust, môi trường hybrid-cloud AWS + OpenStack. GVHD: ThS. Đỗ Thị Phương Uyên.

Báo cáo này nối tiếp `BAOCAO-TIEN-DO-2026-10-30.md`. Nội dung mới: (1) triển khai lại toàn bộ hệ thống sau
khi đổi tài khoản AWS; (2) kiểm chứng sau triển khai; (3) kết quả cổng kiểm thử 2 giờ trên hạ tầng mới;
(4) đợt thu dữ liệu 150 giờ đã khởi động.

Quy ước: **[ĐÃ ĐO]** là số lấy từ log/dữ liệu trong phiên làm việc; **[ĐỌC]** là lấy từ tài liệu, chưa đo lại;
**[SUY LUẬN]** là chưa kiểm chứng. Các số không được làm đẹp; chỗ nào chưa đạt đều nêu rõ.

---

## 0. Tóm tắt

| Hạng mục | Trạng thái |
|---|---|
| Hạ tầng Zero Trust (AWS + OpenStack) | **Đã triển khai lại thành công** trên tài khoản AWS mới; mTLS STRICT hai cụm, toàn bộ pod ứng dụng có sidecar |
| Kiểm chứng chính sách | 10/10 kịch bản kiểm thử qua (BFLA 4/4, lateral 5/5, access-denied 14/14, brute-force 15/15 bị chặn/ghi nhận) |
| Độ trễ PDP | p99 = 2,68 ms (AWS), 2,08 ms (OpenStack) [ĐÃ ĐO]; thấp hơn nhiều so với ngưỡng 20 ms |
| Cổng 2 giờ (gate6) | **Thoát sạch** (`GATE_EXIT=0`, verdict GO): 29 lượt tấn công, 0 lượt hủy, quy trình thu hợp lệ |
| Chỉ số ML trên cổng | **Chưa đạt** (recall A+B 0,47 tại FPR 1%), nhưng chỉ có 19 mẫu dương trong tập kiểm thử nên chưa kết luận được |
| Tín hiệu BOLA ở mức cùng người dùng | Phát hiện lỗi đặc trưng (tính bài đăng công khai là đối tượng); đã sửa, AUC `n_obj_new` 0,531 → 0,826 (mục 4) |
| Thu dữ liệu ≥150 giờ | **Đang thu thật** từ 2026-10-31 11:34 giờ Việt Nam (04:34 UTC); 0/150 giờ hợp lệ ghi nhận (sổ giờ chỉ cập nhật khi khúc 370 phút đóng, khúc đầu khoảng 17:44 giờ Việt Nam); dự kiến xong ~7/11/2026 |
| Hạn đề cương | GD3 (sinh dữ liệu) đến tuần 3 tháng 11/2026; kết thúc 01/01/2027 |

---

## 1. Triển khai lại hạ tầng sau khi đổi tài khoản AWS

### 1.1 Bối cảnh và cấu hình

Tài khoản AWS cũ không còn dùng được. Tài khoản mới (region `ap-southeast-1`) thuộc gói miễn phí, chỉ cho phép
một số loại máy: `t3.micro`, `t3.small`, `t4g.*`, `c7i-flex.large`, `m7i-flex.large`. Loại `t3.medium` (cấu hình
đã khai báo nhưng chưa từng được áp dụng) bị chặn nên không thể dùng. Hạn mức vCPU là 16 (đã dùng 14).

Cấu hình áp dụng (`terraform/aws/terraform.tfvars`):

| Vai trò | Loại máy | Ghi chú |
|---|---|---|
| k3s master + 2 worker | `m7i-flex.large` (2 vCPU, 8 GiB) | thuộc nhóm "flex" được gói miễn phí cho phép |
| gateway, bastion, siem, security | `t3.micro` | không đổi |

OpenStack chạy trên máy ảo GCP hiện tại (5 máy ảo), nối với AWS qua WireGuard.

### 1.2 Kết quả triển khai

`scripts/deploy-all.sh` chạy hoàn tất sau 52 phút 58 giây [ĐÃ ĐO]. Hai sự cố đã gặp và xử lý:

| Sự cố | Nguyên nhân | Xử lý |
|---|---|---|
| Bước 4 báo `openstack: command not found` | Thiếu môi trường `kolla-venv` | Kích hoạt venv rồi chạy lại |
| `crapi-community`/`crapi-workshop` vòng lặp lỗi `Identity service is not healthy: 503` | Pod `crapi-identity` trên OpenStack được tạo trước khi Istio sẵn sàng, không có sidecar (1/1) | `rollout restart` deployment, pod lên 2/2 và các dịch vụ phụ thuộc tự phục hồi |

Việc áp dụng Terraform bị gián đoạn một lần (một node ở trạng thái `stopping`, khóa trạng thái còn sót). Sau
khi khóa tự giải phóng, `plan` chỉ còn 1 thay đổi và `apply` hoàn tất; cả 3 node đều là `m7i-flex.large`.

### 1.3 Kiểm tra sau triển khai [ĐÃ ĐO]

- mTLS STRICT trên cả hai cụm; mọi pod ứng dụng 2/2; BFF trả 200; Loki, Grafana, Keycloak, OPA hoạt động.
- Ba tài khoản tấn công (`testuser01`, `testuser02`, `merchant01`) đăng nhập 200.
- Health-check tổng: PASS 21, WARN 6, FAIL 8. Cả 8 FAIL đều do `ansible-inventory` không có trong PATH của
  phiên chạy, không phải lỗi hệ thống.
- Bộ kiểm thử `crapi_run_all.sh`: 10/10 kịch bản qua. Gồm BFLA 4/4, lateral movement 5/5, access-denied 14/14,
  brute-force 15/15, step-up OTP, leo thang đặc quyền, BOLA tới được ứng dụng (CRS/ModSecurity không ghi nhận gì,
  đúng như dự kiến của đề cương: BOLA hợp lệ về mặt giao thức), `large_response` kích hoạt 1.410.173 byte.
  WAF đang ở chế độ `DetectionOnly`.
- **Một ngoại lệ đã biết**: `crapi-web-permissive` (PeerAuthentication PERMISSIVE cho `app=crapi-web`) là ngoại
  lệ có chủ đích, phục vụ luồng port-forward. Chưa chuyển sang STRICT; sẽ chỉ làm sau cổng và chỉ khi BFF/web vẫn hoạt
  động. Cần nêu trong luận văn như một ngoại lệ so với tiêu chí "100% lời gọi nội bộ qua mTLS".

### 1.4 Độ trễ phụ trội (chỉ tiêu ≤ 20 ms ở p99)

| Phép đo | Kết quả | Mức tin cậy |
|---|---|---|
| Độ trễ quyết định của PDP (cổng gate6) | AWS p99 2,68 ms (n = 35.723); OpenStack p99 2,08 ms (n = 12.607) | [ĐÃ ĐO] |
| Phần phụ trội proxy + OPA, suy từ log Envoy (`response_time − upstream_service_time`) | p50 1 ms, p99 7 ms (n = 470, cụm mới); cụm cũ p50 2 ms, p99 6 ms (n = 22.765) | [ĐÃ ĐO] — **không phải** phép đo chính thức |
| Phép đo chính thức `tests/perf_overhead.py` | **Chưa có kết quả** | — |

`perf_overhead.py` thất bại hai lần: lần 1 do pod trợ giúp (`sleep 90`) hết hạn giữa chừng; lần 2 do lô 150 request
quá hạn vì dịch vụ `crapi-workshop` mất khoảng 2,4 giây mỗi request. Cả hai lần để lại trạng thái tạm thời
(bật `directAccessGrantsEnabled` trên client Keycloak `crapi-bff`; gỡ AuthorizationPolicy `crapi-workshop-opa-authz`).
Đã kiểm tra và khôi phục: `directAccessGrantsEnabled = False`; AuthorizationPolicy khớp bản trong repo (`kubectl diff` rỗng).
Đã sửa script (kéo dài thời gian sống của pod trợ giúp, đảm bảo bước dọn dẹp luôn chạy) nhưng chưa chạy lại.

Độ trễ ~2,4 giây của `workshop` cũng xuất hiện ở cụm cũ (~2,36 giây). Nguyên nhân nghi ngờ là gọi xác thực JWT
xuyên cloud tới `crapi-identity` — **chưa kiểm chứng**. Con số này sẽ được báo như độ trễ cross-cloud, tách khỏi
phần phụ trội của mTLS + OPA, đúng yêu cầu đề cương.

---

## 2. Cổng kiểm thử 2 giờ (gate6) trên hạ tầng mới

Chạy 00:53 → 03:43 UTC ngày 31/10 (N1 nền 3 giờ, N2 nhiễu, chiến dịch tấn công 7.200 giây, rồi pipeline).

### 2.1 Lần chạy thứ nhất bị chặn — nguyên nhân và cách sửa

Lần đầu dừng ở `BLOCKER 1b` (14/15 chủ xe). Nguyên nhân gốc: cộng đồng crAPI gắn sai email tác giả bài đăng
(bài của `victim13` mang email `testuser01`), trong khi `phaseb_seed_verify.sh` loại bài theo email của kẻ tấn công nên
loại nhầm. Đã đổi sang loại theo **mã xe thuộc chính kẻ tấn công**. Sau sửa: 18 vehicleid / 15 chủ xe, qua.

> **Cần nêu trong luận văn:** đây là thay đổi bộ kiểm tra seed được thực hiện *sau khi* thấy cổng thất bại. Nó chỉ
> đổi cách xác định nạn nhân hợp lệ, không đụng tới đặc trưng, mô hình, ngưỡng hay cách gán nhãn.

### 2.2 Kết quả vận hành [ĐÃ ĐO]

- Chiến dịch: **29 lượt, 0 lượt hủy**, đủ họ bola, bfla, lateral_movement, brute_force, access_denied_spike,
  large_response, mỗi họ có cả biến thể train và holdout.
- BOLA: 12 lượt, 69 cửa sổ tấn công, ba kẻ tấn công luân phiên (`testuser02` 24, `merchant01` 24, `testuser01` 21 cửa sổ).
  Tiêu chí "≥ 2 kẻ tấn công BOLA khác nhau" đạt.
- Kiểm nhịp burst so với slow-drip: đạt ở bola, bfla, access_denied_spike; brute_force và large_response được miễn
  theo quy định của runbook (trục giữ riêng không phải khoảng cách giữa request).
- Xuất log: 6 khúc, đủ ba luồng envoy / opa / bff.
- Đối chứng âm: PR-AUC 0,0625 so với base rate 0,0475 → đạt.
- Kiểm tra rò rỉ: `gap_mean`, `gap_var` bị gắn cờ (v2 dùng `gap_cv`, không bị ảnh hưởng); 16 định danh bị gắn cờ là
  mã xe nạn nhân; rò rỉ theo path đã được pipeline tự loại. Verdict pipeline: **GO**.

### 2.3 Chỉ số mô hình trên cổng (không dùng làm kết quả cuối)

| Cấu hình | PR-AUC | Recall @ ngưỡng chọn trên validation | FPR thực |
|---|---|---|---|
| baseline `n_obj_new` | 0,0744 | — | — |
| A | 0,6086 | 0,5789 | 0,0367 |
| A+B | 0,5584 | 0,4737 | 0,0105 |

Ba tiêu chí chưa đạt: recall ≥ 0,80 (được 0,47), A+B vượt A (CI [−0,159; 0,123] chứa 0), recall biến thể chưa thấy ≥ 0,70
(được 0). Tập kiểm thử chỉ có **19 cửa sổ dương thuộc 3 lượt**, phạm vi `same-user` không đủ mẫu để đánh giá. Do đó
các số này **không đủ cơ sở thống kê** để kết luận về mô hình; chúng chỉ chứng minh quy trình chạy được từ đầu đến cuối.
A+B vượt baseline `n_obj_new` (CI [0,079; 0,837], đạt).

---

## 3. Gán danh tính người dùng

Trong gate6, 47,2% sự kiện OPA gán được người dùng qua cookie phiên, 52,8% không gán được [ĐÃ ĐO]. Phân tích hai khúc
(c0003, c0005) cho thấy phần không gán được chủ yếu là các hop dịch vụ-với-dịch vụ không mang cookie/JWT theo thiết kế
(`crapi-community→identity`, `crapi-workshop→identity`), được tính là thực thể workload. Request BOLA
(`/vehicle/<id>/location`) mang token ở cả 22/22 hop được kiểm và gán đúng cho kẻ tấn công. Do vậy đây không phải
nguồn mất nhãn BOLA. (Mẫu phân tích nhỏ: hai khúc, 22 request BOLA.)

---

## 4. Sự cố đặc trưng BOLA phát hiện sau cổng và cách sửa

### 4.1 Phát hiện [ĐÃ ĐO]

So sánh 69 cửa sổ tấn công BOLA với 195 cửa sổ lành tính của chính ba tài khoản tấn công (137 `benign`, 58 `benign_noise`),
AUC đơn đặc trưng **trước khi sửa**:

| Đặc trưng | Nhóm | AUC trước sửa | AUC sau sửa |
|---|---|---|---|
| `n_obj_new` | A | 0,531 | **0,826** |
| `frac_obj_new` | A | 0,392 | **0,809** |
| `n_obj` | A | 0,594 | 0,990 |

Cửa sổ lành tính của tài khoản tấn công có trung vị 7 đối tượng, 6 trong số đó "mới" (trước sửa); lượt BOLA chỉ chạm 2–8 nạn nhân
nên không nổi bật. Chỉ tiêu đặt trước (AUC `n_obj_new` ở phạm vi cùng người dùng > 0,7) chưa đạt trước sửa.
(Lưu ý: so trung bình trên mọi thực thể cho kết quả đẹp hơn, nhưng đó là so chéo loại thực thể, không dùng.)

### 4.2 Nguyên nhân gốc

`object_ids()` trong `ml/features_v2.py` tính cả **ID chuỗi mờ của bài đăng cộng đồng** (`/posts/<id>`) là "đối tượng". Bài đăng cộng
đồng là nội dung công khai, không có chủ sở hữu, nên đọc chúng không phải vi phạm quyền sở hữu đối tượng. Lưu lượng nền N1 duyệt
nhiều bài mỗi cửa sổ nên đưa `n_obj_new` của lưu lượng hợp lệ ngang với BOLA.

### 4.3 Sửa

Bỏ ID chuỗi mờ khỏi `object_ids()` (giữ UUID, số nguyên theo tài nguyên, tham số `*_id`). Chỉ là thay đổi đặc trưng ngoại tuyến:
**không ảnh hưởng dữ liệu thô** nên đợt thu 150 giờ không phải dừng; đặc trưng được dựng lại từ log thô sau khi thu. `selftest` vẫn qua.
Đã đóng băng lại `results/final/FROZEN.sha256` (4 file khớp).

> **Cần nêu trong luận văn:** đây là sửa định nghĩa đặc trưng nhóm A dựa trên dữ liệu **cổng kiểm thử** (không phải dữ liệu thu
> thật, chưa xem kết quả test của đợt 150 giờ). Căn cứ là định nghĩa BOLA của đề cương (vi phạm quyền sở hữu đối tượng).
> Bản trước sửa được giữ trong lưu trữ phiên làm việc để so sánh nếu giảng viên yêu cầu.

### 4.4 Điểm còn mở

- Chạy lại `evaluate.py` trên dữ liệu gate sau sửa cho kết quả mô hình **không có ý nghĩa**: tập train chỉ còn 1 lượt dương (4 cửa sổ).
  Số cửa sổ dương trong `evaluate.py` giảm so với trước sửa (16 → 4); lý do chưa được giải thích và cần kiểm tra trên dữ liệu thật.
- `n_obj` AUC 0,990 nghĩa là gần như "có chạm đối tượng có chủ hay không"; phải xem SHAP để chắc mô hình không chỉ học đường tắt này.
- `xcloud_ratio` AUC 0,718 ở cổng nhưng trước đây gần như hằng số; chưa kiểm chứng đó có phải đặc trưng thật.
- Nếu `same-user` trên dữ liệu 150 giờ vẫn yếu, đó vẫn là kết quả hợp lệ nếu báo cáo trung thực.

---

## 5. Đợt thu dữ liệu 150 giờ

- Khởi động 2026-10-31 04:34 UTC trong tmux `collect`; log `~/final_collect.log`; kết quả `results/final/`.
- Quy trình: tiền kiểm (cert thiết bị, BFF mTLS, Loki, decision log OPA đang chảy, seed nạn nhân) đều qua; chiến dịch
  đang ở lượt #7 (lúc 13:03 giờ Việt Nam), 7 lượt tấn công đã ghi sổ, chưa có lượt hủy hay BLOCKER.
- Đã lưu sổ chạy cũ thành `tests/runs.archive-202610310434.jsonl`; đóng băng hash `ml/features_v2.py`, `ml/evaluate.py`,
  `ml/score.py`, `policy/variant-split.yaml` vào `results/final/FROZEN.sha256`.
- Ước lượng: khoảng 6,83 giờ thực cho mỗi khúc 370 phút, cần ~25 khúc → khoảng 7 ngày liên tục nếu không có sự cố;
  dự kiến kết thúc khoảng 14:00–15:00 giờ Việt Nam ngày 7/11/2026 nếu không có sự cố; mỗi khúc bị `gap`/`aborted` làm lùi thêm ~7 giờ, nên có thể trễ sang 8–9/11 [SUY LUẬN].
- Rủi ro cần theo dõi: nếu khúc đầu (đóng ~17:44 giờ Việt Nam) bị đánh `gap` hoặc `aborted` thì ~6 giờ đầu không được tính, như khúc `c0002` ở đợt trước.
- Chi phí AWS cho khoảng 6 ngày chạy liên tục chưa được kiểm tra với tín dụng của tài khoản gói miễn phí mới.

---

## 6. Đối chiếu chỉ tiêu mục 7 của đề cương

| Chỉ tiêu | Trạng thái | Đạt? |
|---|---|---|
| 100% lời gọi nội bộ qua mTLS + SPIFFE + PDP | STRICT hai cụm; ngoại lệ `crapi-web-permissive` | Gần đạt (có ngoại lệ có ghi chú) |
| BFLA, lateral movement, thiết bị không đạt posture bị chặn tại PDP | 4/4, 5/5, 14/14 [ĐÃ ĐO] | Có |
| ≥ 150 giờ nền | Đang thu, 0/150 giờ hợp lệ | Chưa |
| ≥ 100 lượt tấn công độc lập | Gate: 12 BOLA; đợt thu đang chạy | Chưa |
| A+B recall ≥ 0,80 @ FPR 1%, vượt baseline và A | Cổng: 0,47; chưa đủ mẫu | Chưa chứng minh |
| ≥ 70% trên biến thể chưa thấy | Cổng: 0 trên 3 lượt dương | Chưa chứng minh |
| Đối chứng âm ≈ base rate | 0,0625 so với 0,0475 | Có (trên cổng) |
| Phụ trội ≤ 20 ms ở p99 | PDP p99 ≤ 2,7 ms; suy từ log p99 7 ms; đo chính thức chưa có | Một phần |
| Cross-cloud báo riêng | Workshop ~2,4 giây/request, nguyên nhân chưa kiểm chứng | Một phần |
| Chấm điểm bất đồng bộ / shadow | `ml/score.py` có, chưa thử với `incident-analyzer` thật | Một phần |

---

## 7. Thay đổi và hạn chế cần ghi rõ trong luận văn

| Nội dung | Ghi chú |
|---|---|
| Loại máy `m7i-flex.large` thay cho `t3.medium` | Do giới hạn gói miễn phí; không ảnh hưởng thiết kế |
| Sửa `phaseb_seed_verify.sh` sau khi cổng thất bại | Chỉ đổi cách xác định nạn nhân (mục 2.1) |
| `auto_after_gate.sh`, `perf_overhead.py` sửa | Sửa tính đúng đắn quy trình; tiêu chí nghiệm thu không đổi |
| Nhiễu N2 dời sang `victim01..15` (`N2_ATTACKER_PCT=10`) | Đã ghi từ báo cáo 30/10; 70% cửa sổ của tài khoản tấn công là `benign` |
| Bỏ ID bài đăng công khai khỏi `object_ids()` | Sửa sau khi thấy dữ liệu cổng (mục 4.3) |
| Một trust domain; `xcloud_ratio` gần hằng số | Hạn chế của SPIFFE federation chưa làm |
| `lateral_movement` không sinh cửa sổ tấn công; WAF `DetectionOnly` | Ngoài mục tiêu ML; ghi vào hạn chế |
| Hash `ml/score.py` đã lệch FROZEN cũ | Đóng băng lại ở `results/final`; không ảnh hưởng đánh giá |
| Mã chưa commit | `phaseb_*`, `crapi_noise_n2.sh`, `seed_verify`, `auto_after_gate`, `perf_overhead`, `k8s-tunnel`, `open-admin-uis`; cần commit để có mốc tái lập |

---

## 8. Kế hoạch tiếp theo

1. Theo dõi đợt thu sau mỗi khúc: trạng thái `valid`, tỷ lệ aborted, phân bố BOLA theo tài khoản và thời gian.
2. Dựng lại đặc trưng từ log thô đợt thu bằng bản đã sửa; kiểm tra lại AUC `same-user` trên khúc đầu tiên (mục 4).
3. Sau khi thu xong: chạy `features_v2.py` → `evaluate.py` (3 cấu hình), xem số mẫu dương của `same-user` trước khi đọc bất kỳ recall nào.
4. Đo phụ trội chính thức bằng `perf_overhead.py` (lô nhỏ hơn) và đo cross-cloud riêng.
5. Quyết định `crapi-web-permissive`; kiểm tra tín dụng AWS; commit mã.
6. Viết báo cáo khóa luận.

### Việc cần từ giảng viên
- Xác nhận việc sửa định nghĩa đặc trưng nhóm A (mục 4.3) là chấp nhận được.
- Xác nhận chấp nhận kết quả âm của nhóm B nếu xảy ra.
