# KẾ HOẠCH HOÀN THIỆN KLTN — đối chiếu đề cương và việc còn lại

Lập ngày 2026-11-11. Hạn đề cương: 2027-01-01 (còn ~7 tuần).
Nguồn: kết quả trong `results/final/`, log `~/perf_1110*.log`, `ml/README.md`,
`HUONG-DAN-TIEP-THEO-VM.md`, `baocao-ml-dl/BAOCAO-TIEN-DO-2026-10-31.md`.

**Lưu ý về độ tin cậy.** File PDF đề cương (`~/DeCuongChiTiet_KLTN_ZTA.pdf`) KHÔNG đọc trực tiếp
được trên VM (thiếu công cụ trích PDF). Các tiêu chí dưới đây lấy từ `ml/README.md`, báo cáo
tiến độ 31/10 và log cổng; trước khi nộp phải đối chiếu lại với PDF gốc. Mục nào chưa kiểm
chứng đều ghi "[CHƯA KIỂM CHỨNG]".

---

## 1. Hiện trạng so với tiêu chí

| Tiêu chí đề cương | Trạng thái | Bằng chứng / ghi chú |
|---|---|---|
| Hạ tầng Zero Trust chạy thật (OpenStack + AWS) | ĐẠT | Giai đoạn A đã kiểm toán. BFLA 4/4, lateral movement 5/5, posture 14/14 bị PDP chặn |
| ≥ 150 giờ dữ liệu nền | ĐẠT | 154,174 giờ hợp lệ, 26 khúc (`results/final/chunks/`), log `final_collect.log` |
| ≥ 100 lượt tấn công độc lập | [CHƯA KIỂM CHỨNG] | Gate: 1.763 cửa sổ tấn công; đo độ trễ có 135 lượt (54 train + 81 holdout, 78 BOLA). Cần đếm tổng số lượt độc lập từ `tests/runs.jsonl` |
| XGBoost 3 cấu hình baseline / A / A+B | ĐẠT | `results/final/eval_pack/eval_result.json` (289 mẫu dương ở test) |
| Recall ≥ 0,80 @ FPR 1% (theo cửa sổ) | ĐẠT trên kiểu tấn công đã thấy | A+B: all 1,000; user 0,979; same-user 0,983 (`recall_at_val_thr`) |
| A+B vượt baseline và A | ĐẠT | CI bootstrap 95% của (A+B − A) không chứa 0: all [0,024; 0,113], user [0,014; 0,098], same-user [0,0004; 0,008] |
| ≥ 70% trên biến thể chưa thấy | MỘT PHẦN | Slow-drip, recall theo cửa sổ. Sau khi làm mượt `mean5` + tăng cường: `all` 0,871 (`variant_smooth_aug`). `same-user` chỉ 0,57–0,60 (`variant_analysis_clean`, chưa làm mượt). Recall theo lượt: 0,88–1,00 |
| Đối chứng âm ≈ base rate | ĐẠT | Bản `eval_pack`, PR-AUC đối chứng âm so với base rate test: all 0,0062 / 0,0076; user 0,0182 / 0,0259; same-user 0,1218 / 0,1277 |
| Độ trễ phát hiện | ĐẠT | Trung vị 1 cửa sổ (`cumulative_final/gate_result.json`, `detection_latency`) |
| Phụ trội độ trễ p99 ≤ 20 ms | CHƯA ĐO | Xem §3.2 |
| Cross-cloud báo riêng | CHƯA ĐẠT | ~2,4 s/request, chưa rõ nguyên nhân. Xem §3.3 |
| Chấm điểm shadow mode | MỘT PHẦN | `ml/score.py` có; chưa chạy với Loki thật, chưa có làm mượt, `--post` chưa nối được. Xem §3.4 |
| Cảnh báo kèm bằng chứng (incident-analyzer) | CHƯA LÀM | Thiếu endpoint tạo evidence mới. Xem §3.4 |
| Báo cáo khóa luận | CHƯA LÀM | Xem §5 |

### 1.1 Điểm yếu đã biết (phải ghi trung thực vào luận văn)
1. Slow-drip thưa, phạm vi `same-user`, recall theo cửa sổ thấp (0,39–0,60 trước làm mượt).
2. `gap_var` bị gate cờ rò rỉ (`leakage_flagged`, AUC attack vs noise = 0,3714, miền giá trị tách rời). Chưa có ablation.
3. Gate cảnh báo `attack_idle` holdout = 97% (54.746/56.287): slow-drip quá thưa so với cửa sổ 60 s.
4. `posture_bad` không tính được từ log (`features_not_computable`).
5. Tiêu chí recall theo lượt (`docs/FEATURES-GIAIDOAN-C.md`) khác recall theo cửa sổ (đề cương). Đề cương mới là nguồn chính (`ml/README.md`).
6. Số liệu cũ `eval_w300` (format `legacy`) cho A+B không hơn A, recall ~0,5. Đó là đặc trưng nhóm A TRƯỚC khi sửa định nghĩa; phải giải thích rõ lý do sửa (báo cáo 31/10 §4.3) và chỉ dùng số v2 làm kết quả chính.
7. Nhiều lần chạy đánh giá (`eval_v2`, `eval_1109`, `eval_hist`, `eval_hist_v3`, `eval_tuned`, `eval_pack`, `eval_model`): chưa ghi rõ bản nào là bản chính thức. Xem §3.5.

---

## 2. Thứ tự thực hiện

| Tuần | Việc | Mục |
|---|---|---|
| Ngay | Gửi câu hỏi cho giảng viên (vì chờ phản hồi lâu) | §4 |
| 1 | Bật lại tunnel AWS; commit code; ablation `gap_var`; chốt bản đánh giá chính thức | §3.1, §3.6, §3.5 |
| 2 | Đo p99 phụ trội; đo cross-cloud | §3.2, §3.3 |
| 2–3 | Shadow mode + nối incident-analyzer | §3.4 |
| 3–4 | (Tùy chọn) nâng `same-user` slow-drip | §3.7 |
| 3–7 | Viết khóa luận, vừa viết vừa bổ sung số liệu | §5 |

---

## 3. Chi tiết từng việc

### 3.1 Khôi phục kết nối AWS

Hiện trạng đo ngày 2026-11-11 17:02: `ctx-openstack` OK (pod `postgresdb`, `crapi-identity`,
`opa-server` Running); `ctx-aws` lỗi `dial tcp 127.0.0.1:6444: connection refused`, nghĩa là tunnel
SSH tới bastion AWS không chạy. Ngày 10/11 từng lỗi `TLS handshake timeout` (tunnel chập chờn).

```bash
cd ~/KLTN/Zero-Trust-based-Security-Detection-and-Response
scripts/k8s-tunnel.sh status aws           # cú pháp: <up|down|status|verify|sync> [all|aws|openstack]
scripts/k8s-tunnel.sh up aws                # dựng lại tunnel AWS
scripts/k8s-tunnel.sh verify aws            # kiểm tra
ls ansible/inventory/hosts.yml              # IP bastion lấy từ đây; file này đang bị sửa, chưa commit
```
Biến mặc định của `scripts/k8s-tunnel.sh`: cổng AWS 6444 (`AWS_K8S_LOCAL_PORT`), OpenStack 6445
(`OS_K8S_LOCAL_PORT`), khóa `~/.ssh/ztlab-key`, user `ubuntu`. Trạng thái tunnel ghi ở
`/tmp/ztlab-tunnel-<aws|os>.state`.

Kiểm tra sau khi bật:
```bash
cat /tmp/ztlab-tunnel-aws.state                 # phải là "UP"
timeout 20 kubectl --context ctx-aws -n crapi get pods
```
Nếu bastion không trả lời: kiểm tra instance AWS còn chạy không, Elastic IP có đổi không, và tín
dụng AWS còn không (báo cáo 31/10 đã ghi chú dùng `m7i-flex.large` do giới hạn gói miễn phí).
**Tiêu chí xong:** `kubectl --context ctx-aws -n crapi get pods` trả danh sách pod, không lỗi.

### 3.2 Đo phụ trội độ trễ p99 (mục tiêu ≤ 20 ms)

Hiện trạng: chưa có `results/perf_overhead.json`. Các lần chạy `~/perf_1110.log` … `perf_1110d.log`
đều lỗi giữa chừng. Lần `perf_1110c.log` đã gửi xong 2.050 request cho cấu hình (1) full rồi lỗi
`subprocess.TimeoutExpired` ở `kubectl exec` (hết thời gian, đường tới AWS chậm); lần `perf_1110d.log`
lỗi `TLS handshake timeout` ngay khi lấy tên pod. Tức là lỗi do kết nối, chưa phải lỗi logic đo.

Công cụ: `tests/perf_overhead.py`. Đo cặp `bff → crapi-workshop` (`GET /workshop/api/shop/products`),
JWT Keycloak thật, 3 cấu hình: (1) mTLS STRICT + OPA, (2) bỏ tạm `AuthorizationPolicy`
`crapi-workshop-opa-authz`, (A0) app-only qua loopback. Phụ trội ≤ cận trên = (1) − (A0);
(1) − (2) ≈ chi phí OPA. Script tự hoàn nguyên cấu hình trong khối `finally`.

Tùy chọn có sẵn: `--n` (mặc định 2000), `--warmup` (50), `--skip-crosscloud`, `--output`.

```bash
# 1) thử lô nhỏ trước để chắc đường kết nối ổn
python3 tests/perf_overhead.py --n 300 --warmup 30 --skip-crosscloud \
        --output results/perf_overhead_smoke.json
# 2) nếu ổn, chạy chính thức (≥ 2000 theo đề cương/vòng 2026-09-29)
python3 tests/perf_overhead.py --n 2000 --warmup 50 --skip-crosscloud \
        --output results/perf_overhead.json
```
Khuyến nghị: chạy trong `tmux`, và chạy lặp nhiều lượt `[a]` vì có `--skip-crosscloud` (script dành
cho việc lặp). Nên chạy ngoài giờ cao điểm để giảm nhiễu mạng.
Sau khi chạy xong, xác nhận cấu hình đã hoàn nguyên (script có tự kiểm; vẫn nên xem thủ công):
```bash
kubectl --context ctx-aws -n crapi get authorizationpolicy crapi-workshop-opa-authz
```
**Tiêu chí xong:** `results/perf_overhead.json` có p50/p95/p99 của (1), (2), (A0); p99 của (1) − (A0)
≤ 20 ms. Nếu vượt, ghi số thật vào luận văn và phân tích nguyên nhân, KHÔNG chỉnh ngưỡng.

### 3.3 Đo cross-cloud riêng

Hiện trạng: workshop ~2,4 s/request, nguyên nhân [CHƯA KIỂM CHỨNG] (báo cáo 31/10 §6).
Công cụ: phần `[b]` của `tests/perf_overhead.py` (hàm `measure_cross_cloud_latency`, đọc thời gian
phản hồi từ Loki qua `_loki_query_range`). Chạy khi tunnel đã ổn:
```bash
python3 tests/perf_overhead.py --n 300 --warmup 30 --output results/perf_crosscloud.json
```
Kiểm tra song song để tìm nguyên nhân 2,4 s (giả thuyết, cần xác minh từng cái):
1. RTT thật giữa hai cloud: `ping`/`wg show` handshake gần nhất < 3 phút (mục 1.1 trong `HUONG-DAN-TIEP-THEO-VM.md`).
2. Request đi qua bao nhiêu hop (bff → workshop → identity), cái nào ở cloud nào.
3. Có timeout/retry của Envoy hoặc DNS chậm không (xem log sidecar `istio-proxy`).
**Tiêu chí xong:** có bảng độ trễ cùng-cloud so với cross-cloud, và một nguyên nhân đã xác minh
(hoặc ghi rõ là chưa xác định được kèm các giả thuyết đã loại).

### 3.4 Shadow mode và nối incident-analyzer

Hiện trạng `ml/score.py` (chưa commit, đang sửa):
- Lệnh: `selftest`, `once`, `loop`. Tham số: `--model` (mặc định `ml/model/bola_detector.joblib`), `--loki`
  (mặc định `http://localhost:13100`), `--window`, `--step`, `--out` (mặc định `results/c4/shadow`),
  `--threshold`, `--post`, `--incident-url` (mặc định `http://localhost:8091`), `--bootstrap-hours`, `--interval`.
- `--post` gọi `POST /evidence/{id}/risk-score` của `services/incident-analyzer`; endpoint này chỉ gắn
  điểm vào evidence ĐÃ CÓ. Cảnh báo do ML tự phát hiện chưa có evidence → cần endpoint mới.
- **Lệch với kết quả đánh giá:** làm mượt `mean5` theo entity và tăng cường dữ liệu (`ml/variant_smooth_aug.py`)
  chỉ nằm trong script thử nghiệm; `score.py` chưa áp dụng làm mượt. Nếu triển khai mà không làm
  mượt thì hiệu năng thực tế thấp hơn số 0,871 báo cáo. Phải thống nhất: hoặc thêm làm mượt vào
  `score.py` (nhân quả: chỉ nhìn quá khứ), hoặc báo cáo số không làm mượt cho phần shadow.
- Mô hình đang lưu `ml/model/bola_detector.joblib` (sửa lần cuối 2026-11-10 04:11), TRƯỚC khi chọn siêu
  tham số sạch (`param_select_clean/chosen.json`, ngày 10/11). Cần train lại và lưu lại sau khi chốt cấu hình.

Các bước:
```bash
# a) chốt cấu hình, lưu lại mô hình (xem §3.5)
python3 ml/evaluate.py --features "results/final/features_v2/*.csv.gz" \
        --out results/final/eval_final --save-model --save-scope same-user
# b) kiểm tra chấm điểm cục bộ
python3 ml/score.py selftest
# c) xác thực một chu kỳ trên VM (cần Loki sống; kiểm tra cổng 13100 đã mở)
python3 ml/score.py once --loki http://localhost:13100
# d) chạy shadow liên tục (nên chạy trong tmux), ≥ 24–48 giờ để đo false positive thực tế
python3 ml/score.py loop --loki http://localhost:13100 --interval 60
# kết quả: results/c4/shadow/shadow_scores.jsonl
```
Phần code còn phải viết:
1. Endpoint tạo evidence mới trong `services/incident-analyzer` cho cảnh báo do ML phát hiện, rồi sửa
   `--post` gọi endpoint đó.
2. Cơ chế gửi cảnh báo (email/incident) và mức ưu tiên.
3. Quyết định đặt service ở cloud nào.
Ba điểm trên cần chốt với giảng viên (xem §4).
Yêu cầu đề cương cần chứng minh: chạy song song, không chặn giao dịch (độ trễ p99 giao dịch không
đổi khi bật `score.py`). Đo bằng cách chạy lại §3.2 lúc `score.py` đang chạy và so với lúc tắt.
**Tiêu chí xong:** `shadow_scores.jsonl` có ≥ 24 giờ dữ liệu, có số false positive thực tế; cảnh báo
mẫu xuất hiện trong incident-analyzer kèm bằng chứng; p99 phụ trội không đổi đáng kể.

### 3.5 Chốt một bản đánh giá chính thức (tránh chọn theo test)

Vấn đề: nhiều bản `eval_*` và nhiều lần chạy `variant_analysis_*` trên cùng holdout; nếu chọn cấu hình
theo kết quả holdout thì số báo cáo bị lạc quan. Cách làm:
1. Ghi vào luận văn cấu hình cuối, chọn CHỈ theo validation: siêu tham số trong
   `results/final/param_select_clean/chosen.json` (n_estimators 300, learning_rate 0,05, subsample 0,8,
   colsample_bytree 0,6, max_depth 4, min_child_weight 10); làm mượt + tăng cường chọn theo `Chọn theo val`
   trong `results/final/variant_smooth_aug/report.md` (tăng cường: có; làm mượt: mean5).
2. Chạy đúng MỘT lần cuối trên tập test và lưu bản chính thức:
```bash
python3 ml/evaluate.py --features "results/final/features_v2/*.csv.gz" \
        --out results/final/eval_final --save-model
python3 ml/variant_smooth_aug.py --features "results/final/features_v2/*.csv.gz" \
        --out results/final/variant_smooth_aug_final --scopes same-user,user,all
```
3. Ghi tên bản chính thức vào `results/final/README` hoặc phần phụ lục; các bản `eval_*` khác gọi là
   thử nghiệm trung gian.
4. Ablation `gap_var` (mục 1.1.2): tạo bản đặc trưng bỏ cột `gap_var` rồi chạy lại `evaluate.py`;
   so recall/PR-AUC với bản có `gap_var`. Nếu giảm không đáng kể → bỏ hẳn `gap_var`; nếu giảm nhiều →
   phân tích rò rỉ (giá trị tách rời giữa attack và noise do cấu hình thu, không phải hành vi).
   Làm trước khi chốt số cuối.
5. Với `same-user` slow-drip: tính khoảng tin cậy bootstrap theo lượt cho chênh lệch A+B − A (hiện
   0,573 so với 0,600 chưa có CI, không kết luận được ai hơn).
6. Đếm lại số lượt tấn công độc lập (mục 1, hàng "≥ 100 lượt"): lọc `tests/runs.jsonl` theo trạng thái
   hợp lệ (xem `tests/filter_runs.py`) rồi đếm theo kịch bản.

### 3.6 Commit mã để có mốc tái lập

Hiện chưa commit (git status ngày 2026-11-11): `ml/evaluate.py`, `ml/features_v2.py`, `ml/score.py`,
`ml/variant_analysis.py`, `scripts/k8s-tunnel.sh`, `scripts/open-admin-uis.sh`, `tests/*` (7 file),
`ansible/inventory/hosts.yml`, `ansible/inventory/hosts.yml.bak`, `tests/runs.jsonl.progress`; chưa
theo dõi: `ml/select_params_clean.py`, `ml/variant_smooth_aug.py`, `ml/xuser_extract.py`,
`baocao-ml-dl/BAOCAO-*-2026-10-3*.md`, `.env.bak-before-aws-key`.

**Cảnh báo bảo mật:** KHÔNG commit `.env.bak-before-aws-key` (có thể chứa khóa AWS) và kiểm tra
`ansible/inventory/hosts.yml*` không chứa bí mật/IP nội bộ không muốn công khai. Thêm vào `.gitignore`
hoặc xóa. Kiểm tra trước khi commit:
```bash
git diff --stat
git diff ansible/inventory/hosts.yml | head -40
grep -nE 'AKIA|aws_secret|password' .env.bak-before-aws-key 2>/dev/null | cut -c1-40
```
Đóng băng: ghi lại hash của `ml/score.py`, `ml/features_v2.py`, `policy/variant-split.yaml` (đã
đóng băng, `frozen: true`, KHÔNG sửa) vào `results/final/FROZEN.sha256`.

### 3.7 (Tùy chọn) Nâng recall `same-user` slow-drip

Chỉ làm nếu còn thời gian sau §3.2–3.5. Không cần thu lại dữ liệu; sửa `ml/features_v2.py`.
1. Ghép đặc trưng nhiều độ rộng (cửa sổ 60/300/600 s; bảng đặc trưng đã có 3 độ rộng) vào một mô hình.
2. Thêm đặc trưng tích lũy theo người gọi (ví dụ số object khác nhau đã truy cập trong 10–30 phút
   gần nhất, tỉ lệ object không thuộc về người gọi), tính nhân quả (chỉ quá khứ).
3. Mở rộng đặc trưng quan hệ sở hữu đối tượng (liên quan `ml/obj_share.py`).
Mỗi thay đổi phải khai báo TRƯỚC khi chạy và đánh giá theo cùng giao thức `variant_analysis.py`
(train chỉ burst, test trên slow-drip, ngưỡng FPR 1% chọn trên validation). Nếu không cải thiện
→ ghi vào mục hạn chế.

---

## 4. Câu hỏi cần hỏi giảng viên (gửi sớm)

1. Có chấp nhận việc sửa định nghĩa đặc trưng nhóm A sau khi thấy dữ liệu cổng không (báo cáo 31/10 §4.3)?
   Cần nêu rõ: sửa gì, vì sao, bằng chứng trước/sau.
2. Có chấp nhận tiêu chí "≥ 70% trên biến thể chưa thấy" tính theo lượt tấn công thay cho theo cửa sổ,
   cho phạm vi `same-user` slow-drip (theo cửa sổ chỉ 0,57–0,60 trước làm mượt)?
3. Có chấp nhận ghi nhận kết quả hạn chế của nhóm B trên `same-user` slow-drip nếu không cải thiện?
4. Thiết kế Bước 5: đặt dịch vụ chấm điểm ở cloud nào; endpoint tạo evidence mới ra sao; cơ chế gửi
   cảnh báo (email/incident)? (`HUONG-DAN-TIEP-THEO-VM.md` §5)
5. Nếu AWS không phục hồi được: có chấp nhận đo độ trễ chỉ trên OpenStack (ghi rõ hạn chế) không?

---

## 5. Khung khóa luận (gợi ý, đối chiếu với mẫu của khoa)

1. Mở đầu, mục tiêu, phạm vi.
2. Cơ sở lý thuyết: Zero Trust, SPIFFE/SPIRE, OPA, BOLA, XGBoost.
3. Thiết kế và triển khai hạ tầng (Giai đoạn A). Kết quả chặn BFLA / lateral movement / posture.
4. Thu thập dữ liệu (Giai đoạn B): kịch bản, gán nhãn offline, cổng chất lượng, lần thu đầu bị loại
   (51,3 giờ do đường tắt entity) và lần thu lại 154,17 giờ.
5. Đặc trưng và mô hình (Giai đoạn C): nhóm A/B, giao thức đánh giá, kết quả §1.
6. Phân tích biến thể chưa thấy, hạn chế `same-user` slow-drip.
7. Triển khai shadow mode và độ trễ phụ trội.
8. Kết luận, hạn chế, hướng phát triển.
Phụ lục: bảng đối chiếu tiêu chí, danh sách bản đánh giá, lệnh tái lập, hash đóng băng.

Hạn chế bắt buộc nêu: một trust domain (`xcloud_ratio` gần hằng số); `lateral_movement` không sinh
cửa sổ tấn công; WAF `DetectionOnly`; `posture_bad` không tính được; mô hình `m7i-flex.large`
thay `t3.medium`; mật độ slow-drip thấp so với cửa sổ; kết quả cao nhất là trên kiểu tấn công đã thấy.

---

## 6. Rào chắn (đừng làm)
Giữ nguyên mục 6 của `HUONG-DAN-TIEP-THEO-VM.md`. Thêm:
- KHÔNG chọn cấu hình hoặc ngưỡng theo kết quả test/holdout.
- KHÔNG chỉnh ngưỡng 20 ms hoặc 0,70/0,80 để "đạt".
- KHÔNG đưa số liệu `legacy`/`eval_w300` vào kết quả chính.
- KHÔNG commit file có khóa hoặc bí mật.
