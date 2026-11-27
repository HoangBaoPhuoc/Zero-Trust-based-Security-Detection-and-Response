# ml/ — Giai đoạn C: phát hiện BOLA theo đề cương KLTN

## Bản sửa ngày 16/11/2026

Pipeline development hiện tại: `bash scripts/run_thesis_collection_v4.sh`.
Collector v4 thu vehicle và mechanic report, tách nhãn nguồn request khỏi kết quả khai thác,
kiểm bằng chứng response và runtime trước/sau. Runner kiểm manifest phiên bản mới và dùng output mới.
Đây là lượt development nhiều giờ; lệnh không tự train, chạy confirmation hay triển khai model.

Scorer prospective: `ml/online_shadow_v4.py` dùng schema HTTP/OPA hiện tại, lưu thời điểm
quan sát đầu tiên và áp cùng deadline cho A/B. Cần model được train/freeze đúng phiên bản;
model và dữ liệu legacy không được tự chuyển sang schema mới.

Xem [trạng thái sửa và giới hạn](../docs/REMEDIATION-V4-2026-11-16.md). Runner ngày 15/11 được giữ để tái hiện lịch sử;
manifest cũ có thể không còn khớp code hiện tại và không được dùng cho đợt thu mới.

`ml/features.py` là bộ trích xuất mặc định cho dữ liệu mới: A chỉ từ HTTP;
B chỉ từ OPA, quyết định thiếu giữ là unknown; đếm object gồm cả public post.
Trước khi trích xuất phải qua kiểm tra từng cặp đối chứng và bằng chứng response.
Schema được ghi trong `feature-schema.json`; phải train và khóa model theo
schema này trước khi chấm điểm. Không nạp feature mới vào model legacy.

Sau collection, wrapper tạo `experiment-data` với A_strong từ HTTP.
`bola_experiment.py develop` train bốn cấu hình A/A+B và A_strong/A_strong+B,
baseline luật, negative controls và TreeSHAP. Cần ba dataset development riêng
đủ history/buffer; không auto-train từ một pilot nhỏ. `confirm` chấm model/ngưỡng
đã khóa; `score` là batch shadow theo schema mới. Chưa phải dịch vụ Loki mới.
Xem lệnh và các giới hạn trong tài liệu pipeline ở link bên trên.

Các lệnh `features_v2`, `evaluate.py` và `score.py` bên dưới phục vụ pipeline
legacy để tái lập kết quả cũ; chúng không phải đường train/deploy của schema mới.
Pilot chưa thay thế yêu cầu 100 lượt tấn công, 150 giờ nền và xác nhận độc lập.
Chi tiết: [bản sửa code](../docs/BOLA-EXPERIMENT-CODE-2026-11-15.md).

Nguồn sự thật cho tiêu chí: **đề cương chi tiết** (mục 6 Bước 2–4, mục 7), không
phải `docs/FEATURES-GIAIDOAN-C.md` (tài liệu đó chốt recall theo lượt, đề cương
dùng recall theo cửa sổ 5 phút tại FPR 1%).

| File | Việc |
|---|---|
| `features_v2.py` | Log thô Giai đoạn B → bảng đặc trưng: cửa sổ 300 s trượt 60 s, nhóm A/B theo đề cương, nhãn theo lượt |
| `evaluate.py` | Baseline / A / A+B (XGBoost), chia theo khúc có khúc đệm, PR-AUC, recall@FPR 1%, CI bootstrap theo lượt, đối chứng âm, biến thể chưa thấy, 3 phạm vi âm; `--save-model` đóng gói mô hình A+B cho Bước 5 |
| `score.py` | **Bước 5** — dịch vụ chấm điểm rủi ro shadow mode: kéo log gần nhất từ Loki → featurize bằng `features_v2` → nạp mô hình → ghi nhật ký shadow (tùy chọn phát cảnh báo) |
| `run_collector.sh` | Chạy cả quy trình trên máy thu |

## Bước 5 — chấm điểm rủi ro (shadow mode)

```bash
python3 ml/score.py selftest                          # kiểm phần chấm điểm, không cần Loki
python3 ml/score.py once --loki http://localhost:13100 # một chu kỳ, xác thực trên VM
python3 ml/score.py loop --loki http://localhost:13100 --interval 60
```

Chạy SONG SONG, chỉ đọc log sau khi đã ghi → không nằm trên đường xử lý đồng bộ,
cần đo overhead tài nguyên để xác nhận ảnh hưởng đến độ trễ giao dịch (ràng buộc đề cương mục 7). Mặc định **shadow**
(chỉ ghi `results/c4/shadow/shadow_scores.jsonl` để đo false positive thực tế).
`--post` phát cảnh báo tới incident-analyzer — còn TẠM: cần endpoint tạo evidence
cho cảnh báo do ML phát hiện (xem `HUONG-DAN-TIEP-THEO-VM.md` §5). Cần mô hình
đã đóng gói (`evaluate.py --save-model`) trước.

## Đóng gói mô hình cho Bước 5 (dịch vụ chấm điểm)

```bash
python3 ml/evaluate.py --features "results/c4/features_v2/*.csv.gz" \
        --out results/c4/eval --save-model   # mặc định lưu phạm vi same-user
```

Ghi `ml/model/bola_detector.joblib` gồm `{model, feature_cols, threshold,
format, scope, fpr_target, backend}`. Dịch vụ chấm điểm (Bước 5, CHƯA viết) nạp
lại đúng ba thứ `model` / `feature_cols` / `threshold` để tính điểm trên log
trực tuyến **giống hệt** lúc huấn luyện. Phạm vi mặc định là `same-user` (phép
kiểm shortcut của đề cương); nếu phạm vi đó chưa đủ mẫu để đánh giá — như bộ
49 giờ hiện tại — mô hình **sẽ không được lưu**, đúng với cảnh báo đường tắt ở
mục dưới. `ml/model/` nằm trong `.gitignore`.

## Khác bảng đặc trưng Giai đoạn B ở đâu

| Điểm | Bảng B (`phaseb_gate.py featurize`) | v2 |
|---|---|---|
| Cửa sổ | tumbling 15/30/60/300/600 s | 300 s trượt 60 s (đề cương) |
| Mã đối tượng | `_target_ids`: chỉ số nguyên, nên **= 0 trên mọi cửa sổ BOLA** (vehicle ID là UUID) | UUID + `/<tài nguyên>/<số>` + query `*_id` |
| Gán user | cookie phiên BFF (C1) | cookie **hoặc JWT** (Bearer / X-Access-Token), nên BOLA burst có nhãn |
| Đặc trưng "mới" | không có | `n_obj_new`, `frac_obj_new` (A); `n_pair_new`, `n_xcloud_pair_new` (B), tính nhân quả |
| Cross-cloud | không có | `xcloud_ratio` từ SPIFFE `aws/` và `openstack/` |
| posture / step-up | đọc `device_posture` ở cấp cao nhất của decision log, nên luôn = 0 | header `x-device-posture`, `acr` trong JWT |
| Khớp entity khi gán nhãn | khớp chuỗi con hai chiều | khớp chính xác |

`features_v2.py` import `tests/phaseb_gate.py` để dùng lại phần đọc luồng,
sắp thứ tự (`_resort_bounded`), `load_runs`, `is_attack_event`. Không sửa file đó.

## Chạy trên máy thu

```bash
git fetch origin && git merge origin/feat/phase-c-ml   # chỉ thêm file mới, không đụng file đang có
bash ml/run_collector.sh          # selftest → inspect → build (lâu) → evaluate
```

Bước `inspect` in khoá trường thật của từng luồng và tỉ lệ sự kiện OPA gán
được user qua cookie / JWT / không gán được. **Xem kết quả này trước khi để
`build` chạy hết 9 khúc**: nếu tỉ lệ JWT = 0% trong khi BOLA burst dùng Bearer,
nghĩa là header token không có trong decision log (cần kiểm cấu hình mask của OPA).

Kết quả gửi lại: `results/c4/inspect.txt`, `results/c4/features_v2/features_v2_meta.json`,
`results/c4/eval/eval_report.md`, `results/c4/eval/eval_result.json`.

## Đánh giá bảng Giai đoạn B đã export (không cần log thô)

```bash
python3 ml/evaluate.py --features "c2-export/*_w300.csv.gz" --out /tmp/eval_b
```

Kết quả trên bảng cũ (22/10): phạm vi `all`/`user` cho recall@FPR1% khoảng 0,85–0,96,
**nhưng là đường tắt**. Mọi cửa sổ tấn công và nhiễu N2 đều thuộc `testuser01`,
user này không có cửa sổ benign nào, nên mô hình tách loại entity chứ không tách
hành vi. Phạm vi `same-user` ở cửa sổ 300 s chỉ có 65 cửa sổ âm trong tập test,
không đủ để đo FPR 1%. Đây là lý do cần sửa kịch bản thu (tài khoản tấn công
riêng, N2 rải trên nhiều user) trước khi thu tiếp.

## Phạm vi âm khi đọc kết quả

- `all`: mọi entity, gồm cả service/IP pod. Dễ đẹp giả.
- `user`: chỉ người dùng.
- `same-user`: chỉ những entity từng là kẻ tấn công. **Đây là phép kiểm shortcut
  mà đề cương yêu cầu.** Chỉ kết luận đạt khi phạm vi này cũng đạt.
