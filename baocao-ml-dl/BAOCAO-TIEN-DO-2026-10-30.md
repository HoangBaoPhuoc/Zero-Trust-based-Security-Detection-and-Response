# BÁO CÁO TIẾN ĐỘ CHI TIẾT — KHÓA LUẬN ZTA (tính đến 2026-10-30)

Nhánh: `feat/phase-c-freeze-gate2`. Báo cáo này gộp và cập nhật `BAOCAO-TONG-HOP-THU-DU-LIEU.md`
(lập 29/10), thêm kết quả kiểm tra nhóm A/B và đối chiếu đề cương làm ngày 30/10.

Quy ước: **[ĐÃ ĐO]** là số lấy từ dữ liệu/log trong phiên làm việc; **[ĐỌC]** là lấy từ tài liệu
trong repo, chưa đo lại; **[SUY LUẬN]** là chưa kiểm chứng. Không số nào được làm đẹp.

---

## 0. Tóm tắt một trang

| Hạng mục | Trạng thái |
|---|---|
| Hạ tầng Zero Trust (Giai đoạn A) | Xong, đã kiểm toán thực thi [ĐỌC] |
| Dữ liệu ≥150 giờ nền | **6,17 / 150 giờ** (đợt thu thật, thiết kế cũ). Đang dừng. |
| Dữ liệu ≥100 lượt tấn công độc lập | 7 lượt BOLA hợp lệ (17 lượt tấn công thành công). Chưa đạt. |
| Mô hình A / A+B | Code đủ (`ml/evaluate.py`); **chưa có kết quả trên dữ liệu thật** |
| Shadow mode + cảnh báo | `ml/score.py` viết xong, **đã sửa lỗi 404 khi nối `incident-analyzer` (30/10)**, chưa thử với dịch vụ thật |
| Việc cần làm trước khi thu 150 giờ | (1) thu thử 2–3 giờ để kiểm chứng thiết kế thu đã sửa; (2) hỏi giảng viên về thay đổi N2 |
| Rủi ro lớn nhất | Nhóm B chưa chứng minh đóng góp; thời gian: cần ~7 ngày thu liên tục |
| Hạn đề cương | GD3 (sinh dữ liệu) đến tuần 3 tháng 11/2026; GD4 từ tuần 4 tháng 11; kết thúc 01/01/2027 |

Câu trả lời ngắn cho "đang ở đâu": **hạ tầng và công cụ xong; đợt thu dữ liệu chính thức chưa bắt đầu
thật sự vì thiết kế thu phải sửa một lần nữa và cần thu thử để kiểm chứng.**

---

## 1. Đề cương yêu cầu gì (đối chiếu để theo dõi)

Nguồn: `DeCuongChiTiet_KLTN_ZTA.pdf` (đề tài phát hiện tấn công vượt quyền bằng học máy dựa trên
nhật ký danh tính và ủy quyền của hạ tầng Zero Trust, hybrid-cloud OpenStack + AWS; 01/09/2026 –
01/01/2027; GVHD: ThS. Đỗ Thị Phương Uyên).

| Nhóm | Chỉ tiêu (mục 7) |
|---|---|
| Hạ tầng | 100% lời gọi nội bộ qua mTLS + SPIFFE + PDP; BFLA, lateral movement, thiết bị không đạt posture bị chặn tại PDP |
| Dữ liệu | ≥100 lượt tấn công độc lập; ≥150 giờ nền; kèm mã sinh dữ liệu và định nghĩa đặc trưng |
| Mô hình | A+B: recall ≥0,80 tại FPR 1% (cửa sổ 5 phút) cho BOLA; vượt baseline và A; bootstrap CI 95% của chênh lệch PR-AUC không chứa 0 |
| Độ tin cậy | Recall ≥70% trên biến thể chưa thấy; đối chứng âm cho PR-AUC ≈ base rate |
| Vận hành | Độ trễ phụ trội ≤20 ms ở p99 (cùng một lời gọi giữa hai dịch vụ); cross-cloud báo riêng; chấm điểm chạy song song |
| Sản phẩm | Ma trận kiểm soát truy cập + Rego, mã nguồn, tài liệu, báo cáo khóa luận |

Phương pháp 5 bước (mục 6): hạ tầng + đóng băng chính sách → đặc trưng (cửa sổ 5 phút trượt 1 phút,
nhóm A/B) → sinh dữ liệu (N1 nền, N2 nhiễu, A tấn công; BOLA chuẩn OWASP + biến thể thủ công) →
XGBoost 3 cấu hình, chia thời gian có buffer, PR-AUC/recall@FPR, shortcut learning, SHAP → shadow mode
+ cảnh báo kèm bằng chứng, không tự thực thi.

Định nghĩa nhóm đặc trưng theo đề cương:
- **A**: đặc trưng HTTP thông thường, kèm đặc trưng gắn người dùng với mã đối tượng (số mã đối tượng
  khác nhau; mã đối tượng chưa từng thuộc tập truy cập của người dùng).
- **B**: đặc trưng chỉ có ở môi trường Zero Trust: số danh tính đích khác nhau, cặp gọi chưa từng
  thấy, tỷ lệ bị PDP từ chối, cùng đặc trưng cross-cloud suy từ SPIFFE ID (tỷ lệ vượt ranh giới,
  cặp cross-cloud chưa từng thấy).

---

## 2. Dòng thời gian

| Ngày | Sự kiện |
|---|---|
| 12–18/10 (đợt thu đầu) | Thu 51,3 giờ hợp lệ, 160 lượt tấn công. **Bị loại** (lỗi đường tắt entity). |
| 27/10 | gate2: `NO_RULE_TIE`. |
| 28/10 | gate3 bị kill (SSH timeout); gate4 chạy trọn, `VERDICT: GO`; gate5. |
| 28–29/10 | Thu thử 7,83 giờ; phát hiện và sửa lỗi gate cộng dồn; 2 commit chuẩn bị thu thật. |
| 29/10 13:07Z | Bắt đầu thu thật (`results/real/`, tmux `real`). |
| 29/10 19:20Z | Khúc `c0001` đóng, hợp lệ, 6,167 giờ. |
| 30/10 02:11Z | `c0002` kết thúc với trạng thái `gap` (0 giờ) do hậu kiểm Loki thất bại; 02:12Z vòng thu dừng ở preflight. |
| 30/10 | Điều tra `c0001`; sửa N2; sửa đường hầm/checkpoint/gate; kiểm A/B; sửa `score.py`. |

---

## 3. Lỗi đã gặp, nguyên nhân, cách sửa, trạng thái hiện tại

### 3.1 Đợt thu đầu (12–18/10) — bị loại

| # | Lỗi | Nguyên nhân | Sửa | Trạng thái |
|---|---|---|---|---|
| 1 | Pool nạn nhân BOLA tụt dưới 10; 3/19 lượt khúc 1 aborted | Bài của nạn nhân bị N1/N2 đẩy khỏi 930 bài gần nhất | `crapi_bola.sh` quét lũy tiến đến khi đủ victim (trần 200 trang); sửa thêm lỗi cú pháp bash và race khi đếm trang | Đã sửa, nghiệm thu 10/10 |
| 2 | Bộ kiểm rò rỉ mù vì ồn (2392 định danh, 77 path gắn cờ) | `min_occ` quá thấp | Nâng `min_occ` lên 10 → 18 định danh, 76 path, lệch về `benign` | Đã sửa |
| 3 | Ba họ tấn công không sinh nhãn; user không có đặc trưng Envoy | Envoy không ghi username → phải join qua `sid`/BFF | Sửa gán nhãn trong `features_v2.py` | Đã sửa |
| 4 | Khúc 8 gap; 10–13 aborted; 14–15 aborted do WireGuard down | Vòng thu bị kill/restart; đường hầm đứt | Thêm quy tắc dừng theo `low_quality`, `ABORT_STREAK_MAX`, ngưỡng aborted theo khúc | Đã sửa |
| 5 | **Đường tắt entity**: mọi lượt BOLA do `testuser01` | Script cứng tài khoản tấn công | Luân phiên 3 tài khoản (`CRAPI_ATTACKER_POOL`) | Dữ liệu cũ **không cứu được**, phải thu lại |

### 3.2 Chuỗi cổng 2 giờ (27–28/10)

| Vòng | Kết quả | Vấn đề → xử lý |
|---|---|---|
| gate2 | `NO_RULE_TIE` | Mô hình không hơn luật `deny_count>0` |
| gate3 | Bị kill sau ~48 phút | SSH timeout gửi SIGHUP → `trap '' HUP` + chạy trong tmux |
| gate4 | `GO` | `seed_posts` 14/15 do 401 thoáng qua → thử lại 3 lần; phép đo nhịp BOLA FAIL do N1 lọt vào cửa sổ → **đổi tiêu chí sang IQR sau khi thấy FAIL** (cần nêu rõ trong luận văn) |
| gate5 | Đã chạy | Pipeline chạy hết với `--test-chunks 2`; `same-user` thiếu mẫu |

Kết quả gate4 [ĐỌC] (chỉ 8 lượt BOLA, 2 giờ, chưa kết luận được thống kê): PR-AUC A 0,9728 / A+B 0,9446
(phạm vi `all`), A+B **không vượt** A; recall A+B tại ngưỡng validation 0,92.

### 3.3 Đợt thu thử và chuẩn bị thu thật (28–29/10)

| # | Lỗi/việc | Cách xử lý |
|---|---|---|
| 1 | Gate cộng dồn cuối vòng thu `FileNotFoundError` (ghi cứng `results/b4/`) | Thay bằng `${RESULTS_ROUND}` |
| 2 | Tiêu chí recall mâu thuẫn giữa `FEATURES-GIAIDOAN-C.md` (theo lượt) và đề cương (theo cửa sổ) | Lấy đề cương làm chuẩn: recall theo cửa sổ 5 phút tại FPR 1%; theo lượt giữ làm số phụ |
| 3 | Recall theo lượt cao theo cấu trúc với lượt dài | Thêm metric `detection_delay` vào `evaluate.py` |
| 4 | `FROZEN.sha256` lệch sau khi sửa `evaluate.py` | Đóng băng lại ở `results/real/FROZEN.sha256` |
| 5 | 10 file sửa chưa commit | Hai commit: `912766af`, `aa3db079` (chưa push) |

Kết quả thu thử: 7,834 giờ hợp lệ, 2 khúc, 0 gap, 0 aborted.

### 3.4 Đợt thu thật (29–30/10)

| # | Lỗi | Nguyên nhân | Sửa / hành động | Trạng thái |
|---|---|---|---|---|
| 1 | `c0002` đánh `gap`, 0 giờ | Hậu kiểm Loki `Connection refused` (đường hầm thu log đứt từ 01:45Z) | Sổ cái chỉ ghi nhận, không sửa được; thẩm định thủ công phần 20:00Z → ~01:45Z trước khi quyết định ghi nhận hay bỏ | Chưa xuất, chưa ghi nhận |
| 2 | Đường hầm thử lại không lùi dần, không báo ra ngoài; mất ~8 giờ mới biết; `/tmp/ztlab-pf.log` phình 48 MB | Thiết kế vòng thử lại | `k8s-tunnel.sh`, `open-admin-uis.sh`: lùi dần có trần, ghi trạng thái, cảnh báo qua `TUNNEL_ALERT_CMD`, cắt log | Đã sửa; thử bằng ssh/kubectl giả, **chưa thử trên đường hầm thật** |
| 3 | `chunk1_checkpoint.log` bị ghi đè giữa các khúc | Tên file cứng | Đặt tên theo thời điểm bắt đầu khúc | Đã sửa; chưa chạy khúc thật. Khúc `c0001` mất bằng chứng checkpoint 4h30 |
| 4 | Gate cuối vòng đọc cứng sổ `tests/runs.jsonl`; chạy với danh sách khúc rỗng | Tham số `$RUNS_FILE` không được dùng | Đọc `$RUNS_FILE`; dừng nếu không có khúc `valid` | Đã sửa; chạy thử trên `c0001` ra thư mục tạm OK |
| 5 | **BOLA bị pha loãng, đặc trưng A và B mất tín hiệu** | Xem §5 | Dời N2 sang `victim01..15` (`N2_ATTACKER_PCT=10`) | Đã sửa code; **chưa kiểm chứng trên hạ tầng thật** |
| 6 | `score.py --post` luôn lỗi 404 (bị nuốt, không ai biết) | Gửi vào `/evidence/ml-alert/risk-score`, id này không tồn tại | Gọi `POST /alerts` tạo evidence rồi `POST /evidence/{id}/risk-score` | Đã sửa 30/10; thử với server giả, **chưa thử với incident-analyzer thật** |
| 7 | `large_response` abort mỗi khúc (exfil ~461 KB, cần >1 MB); `lateral_movement` không sinh cửa sổ attack | Ngoài mục tiêu ML | Cố ý không sửa | Chấp nhận; ghi vào hạn chế |
| 8 | 16 lỗi HTTP 400 mỗi khúc (coupon `TRAC075` cạn) | Dữ liệu seed | Không sửa | Ảnh hưởng 0,05% |

---

## 4. Trạng thái dữ liệu

| Đợt | Giờ hợp lệ | Lượt tấn công | Dùng được? |
|---|---|---|---|
| 12–18/10 (`results/phaseb`) | 51,3 | 160 | **Không**: lỗi entity. Giữ làm bằng chứng "vì sao phải thu lại" |
| Thu thử 28–29/10 (`results/final`) | 7,83 | — | Chỉ kiểm quy trình |
| Thu thật `c0001` (`results/real`) | **6,167** | 17 (7 BOLA) | Vận hành sạch, nhưng thiết kế cũ bị pha loãng → **không dùng đánh giá** |
| Thu thật `c0002` | 0 (gap) | 16 (ghi nhận trong sổ) | Chưa xuất được |

BOLA ở `c0001`: testuser01 ×3, testuser02 ×2, merchant01 ×2 (4 train, 3 holdout). Tần suất ≈1,13 BOLA/giờ
→ ngoại suy ~170 BOLA/150 giờ, đủ ngưỡng 100 nếu thu liên tục [SUY LUẬN].

Ước lượng thời gian thu: mỗi khúc 370 phút (6,17 giờ hợp lệ) cộng ~40 phút hậu kỳ giữa hai khúc ≈ 6,83 giờ.
Cần 25 khúc ≈ **171 giờ ≈ 7,1 ngày** liên tục, chưa tính sự cố.

---

## 5. Kiểm tra chất lượng `c0001` (30/10)

### 5.1 Phần tốt [ĐÃ ĐO]

- Log liên tục, không gap; 2221/2220 bucket 10 giây có dữ liệu ở cả AWS lẫn OpenStack.
- N1: 29.557 request, 16 lỗi (0,054%); 431.541 Envoy + 234.263 OPA + 2.983 BFF = 668.787 sự kiện.
- Bảng v2: 10.674 dòng, không trùng khóa, không `n_req=0`, không thiếu giá trị. Nhãn: benign 9.576,
  benign_noise 862, attack 195, attack_idle 41. Không có cột hằng số.
- 7/7 lượt BOLA có cửa sổ attack (78 cửa sổ BOLA: train 20, holdout 58).

### 5.2 Vấn đề chính: BOLA bị pha loãng [ĐÃ ĐO]

Nguyên nhân gốc là hai thứ cộng lại:
1. `crapi_noise_n2.sh` đặt `N2_USER_POOL` mặc định đúng 3 tài khoản tấn công → 97,8–98,6% cửa sổ của
   3 tài khoản này chạm ≥1 lượt N2.
2. `features_v2.py:278` (`label_window`) gán `benign_noise` chỉ cần chồng thời gian với một lượt N2, và đặc
   trưng gộp **mọi** request của thực thể trong cửa sổ.

Hệ quả: request BOLA chỉ chiếm 1–24% sự kiện trong cửa sổ dương; một lượt chạm 1–10 đối tượng trong khi cửa
sổ chứa 8–14 đối tượng do N1/N2 tạo ra.

Các phương án đã cân nhắc: **A** (dời N2, chọn) · B (đổi cách gán nhãn: lệch đề cương, dễ rò rỉ nhãn) ·
C (giữ nguyên, báo cáo bị pha loãng: gần như chắc không đạt recall ≥0,80).

---

## 6. Kiểm tra nhóm đặc trưng A và B (30/10, mới)

Dựng lại bảng v2 cho `c0001` vào thư mục tạm (không đụng repo), đo AUC đơn lẻ cho BOLA ở mức người dùng
(78 dương, 1.585 âm).

| Đặc trưng | Nhóm | AUC | Nhận xét |
|---|---|---|---|
| `n_obj_new` | A | 0,512 | Gate4 là 0,978: mất tín hiệu do pha loãng |
| `frac_obj_new` | A | 0,578 | — |
| `n_obj` | A | 0,475 | — |
| `n_pair`, `n_dst` | B | 0,503 | Không tín hiệu (PDP cho phép BOLA) |
| `n_pair_new` | B | 0,511 | — |
| `xcloud_ratio` | B | **0,542** | Gate4 là 0,76 → **không tái hiện**, là hiệu ứng dữ liệu nhỏ |
| `n_xcloud_pair_new` | B | 0,511 | — |
| `deny_count`, `deny_rate` | B | 0,686 / 0,689 | **Do nhiễu N2 trộn vào**, không phải tín hiệu BOLA |
| `posture_bad` | B | 0,605 | Cùng nguồn (N2 suy giảm tư thế) |
| `stepup_present` | B (tự thêm) | 0,382 | Xem 6.1 |

### 6.1 Điểm yếu còn lại

| # | Vấn đề | Mức | Xử lý |
|---|---|---|---|
| 1 | `n_pair` = `n_dst` ở 100% dòng (mỗi thực thể một nguồn) → B thực chất có 11 đặc trưng khác nhau | Thấp | Ghi chú trong luận văn |
| 2 | `xcloud_ratio` = 0 ở 69,8% dòng; `n_xcloud_pair_new` >0 chỉ ở 0,5% → hai đặc trưng cross-cloud gần như hằng số (liên quan hạn chế SPIFFE federation) | Trung bình | Kiểm lại khi có dữ liệu mới; ghi vào hạn chế |
| 3 | `stepup_present`: mọi cửa sổ BOLA = 0, 23,7% cửa sổ âm = 1 → chữ ký script tấn công, có thể là shortcut | Trung bình | Xem SHAP; chỉ bỏ nếu có căn cứ trên train/validation |
| 4 | `rw_ratio` không bị chặn trên (max 1951; 30 dòng >1000); BOLA toàn GET | Thấp | Xem SHAP |
| 5 | Pha loãng bởi N2/N1 | Cao | Đã sửa N2; cần thu thử |

Đã kiểm, không phải lỗi: `hist_sec` âm 2.595 dòng (99,7% là `benign`) chỉ là cột meta dùng lọc warm-up
(`evaluate.py:75`), không phải đặc trưng; nhận dạng user từ JWT = 0% là bình thường vì mọi sự kiện có JWT
đều có cookie nên cookie được dùng trước; `n_route` ≠ `n_path`.

### 6.2 Kết luận về nhóm B

Định nghĩa B trong code khớp đề cương (cộng 5 cột nhóm tự thêm: `stepup_present`, `posture_bad`, `n_route`,
`n_route_new_ent`, `edge_entropy`). **Không sửa B vì chưa có lỗi tính toán.** B yếu vì (a) BOLA hợp lệ về
phương thức nên PDP không đổi hành vi (chính đề cương nêu điều này) và (b) dữ liệu bị pha loãng. Chỉ có
thể đánh giá B sau khi thu lại dữ liệu sạch. Nếu A+B không vượt A, đó vẫn là kết quả hợp lệ nếu báo cáo
trung thực kèm phân tích nguyên nhân.

Quy tắc: không thêm/bớt cột sau khi đã xem kết quả test để làm A+B đẹp hơn. Muốn đổi thì chọn trên
train/validation, ghi là bản sửa đổi, đóng băng lại trước khi đánh giá, và báo cả hai phiên bản.

---

## 7. Đối chiếu đề cương

### 7.1 Chỉ tiêu mục 7

| Chỉ tiêu | Trạng thái | Đạt? |
|---|---|---|
| Hạ tầng: mTLS+PDP; BFLA/lateral/posture bị chặn | Kiểm toán thực thi Giai đoạn A | Có |
| ≥150 giờ nền | 6,17 giờ | **Chưa** |
| ≥100 lượt tấn công | 7 BOLA hợp lệ | **Chưa** |
| A+B recall ≥0,80 @FPR 1%, vượt baseline và A | Chưa có kết quả thật; gate4 A+B không vượt A | **Chưa chứng minh** |
| ≥70% trên biến thể chưa thấy; đối chứng âm | Chưa đánh giá | **Chưa chứng minh** |
| Độ trễ ≤20 ms p99 | PDP đạt (p99 4,37 ms AWS; 1,45 ms OpenStack); đầu-cuối chưa chứng minh. Đuôi ≥100 ms (0,66% mẫu) trùng lần OPA tải lại JWKS cross-cloud | **Một phần** |
| Shadow mode, cảnh báo kèm bằng chứng | `score.py` + `incident-analyzer` đã nối (30/10), chưa thử thật | Một phần |
| Sản phẩm (ma trận, Rego, mã, tài liệu, báo cáo) | Có phần lớn; báo cáo khóa luận chưa viết | Một phần |

### 7.2 Phương pháp mục 6

Cửa sổ 5 phút trượt 1 phút, nhãn dương khi có ≥1 lời gọi; nhóm A/B; nền lành tính + kịch bản khác thường +
BOLA chuẩn OWASP; XGBoost 3 cấu hình, chia thời gian có buffer, PR-AUC/recall@FPR, bootstrap CI, đối chứng
âm, biến thể chưa thấy, SHAP (`pred_contribs`): **khớp**. `same-user` là phép kiểm do nhóm tự thêm, không
nằm trong đề cương.

### 7.3 Có cần sửa code theo đề cương không?

Code đủ theo đề cương. Việc còn thiếu chủ yếu là dữ liệu và kết quả, không phải code. Mã còn việc nhỏ:
commit các file thu đã sửa; xử lý thư mục cũ `services/bola-detector/` (chưa đọc nội dung, nằm song song với
`ml/`, cần đánh dấu `legacy` để không gây nhầm bản chính).

---

## 8. Điểm lệch/thay đổi cần ghi rõ trong luận văn

| Thay đổi | Lý do | Ghi |
|---|---|---|
| Thu lại toàn bộ sau đợt 1 (51,3 giờ) | Đường tắt entity | Nêu lỗi và bằng chứng |
| Loại đợt `c0001` | Tài khoản tấn công trộn với N2 | Nêu là sửa đổi sau khi thấy dữ liệu; giữ `results/real/` làm bằng chứng |
| Dời 90% N2 sang `victim01..15` (`N2_ATTACKER_PCT=10`) | Gỡ pha loãng | Chỉ đổi cách sinh dữ liệu, không đổi A/B, mô hình, ngưỡng |
| Tiêu chí nhịp BOLA đổi sang IQR | N1 lọt vào cửa sổ đo; **đổi sau khi thấy FAIL** | Phải nêu, không giấu |
| Thêm `detection_delay` vào `evaluate.py` rồi đóng băng lại | Recall theo lượt cao theo cấu trúc | Chặt hơn đề cương; đóng băng trước khi xem kết quả thật |
| Recall theo cửa sổ 5 phút là chính, theo lượt là phụ | Thống nhất theo đề cương | Nêu rõ |
| `BOLA_WEIGHT=3` | Đạt ≥100 lượt BOLA | Nêu tỉ lệ BOLA trong bộ dữ liệu |
| Sửa `score.py` (30/10) | Lỗi 404 khi phát cảnh báo | Hash `FROZEN.sha256` của `score.py` giờ **không khớp** (kiểm lại: FAILED). Không ảnh hưởng kết quả đánh giá; sẽ đóng băng lại ở round mới |
| 5 cột B tự thêm; `n_pair`=`n_dst`; cross-cloud thưa | — | Tách "B theo đề cương" và "B mở rộng"; ghi hạn chế |

---

## 9. Trạng thái repo

Commit đã có (chưa push): `912766af`, `aa3db079`.

Chưa commit (working tree 30/10): `ml/score.py`, `scripts/k8s-tunnel.sh`, `scripts/open-admin-uis.sh`,
`tests/crapi_noise_n2.sh`, `tests/phaseb_chunk1_checkpoint.sh`, `tests/phaseb_chunk_workload.sh`,
`tests/phaseb_collect_loop.sh`, `tests/runs.jsonl.progress`; file chưa theo dõi: báo cáo, `tests/auto_after_gate.sh`,
các sổ `runs.*`.

Đóng băng (`results/real/FROZEN.sha256`): `ml/features_v2.py` OK, `ml/evaluate.py` OK,
`policy/variant-split.yaml` OK, `ml/score.py` **FAILED** (do sửa 30/10).

Lưu ý: hash không phủ `tests/*` và `scripts/*`, mã thu đã đổi sau mốc "đóng băng mã thu" `608924e3`.
Cần commit trước khi thu thật để có mốc tái lập.

---

## 10. Rủi ro

| Rủi ro | Mức | Ghi chú |
|---|---|---|
| Thời gian: cần ~7 ngày liên tục, GD3 đến tuần 3 tháng 11 | Cao | Phải bắt đầu thu chính thức chậm nhất ~10/11 để xong khoảng 17/11 và còn dư địa |
| N2 mới chưa chạy thật: có thể gặp khóa tài khoản/rate-limit Keycloak với `victim01..15` | Cao | Chưa kiểm chứng |
| Nền N1 vẫn pha loãng BOLA sau khi gỡ N2 | Cao | Chỉ biết sau thu thử |
| Nhóm B không vượt A | Cao | Kết quả âm vẫn hợp lệ nếu trung thực |
| Overhead ≤20 ms p99 đầu-cuối chưa chứng minh | Trung bình | Chuẩn bị báo cáo trung thực |
| `stepup_present`/`rw_ratio` là shortcut | Trung bình | Xem SHAP trên train/validation |
| Vòng thu chưa kiểm chứng trong khúc 370 phút thật với logic abort mới | Trung bình | — |
| Không có cảnh báo ngoài khi đường hầm chết | Trung bình | Đã thêm `TUNNEL_ALERT_CMD`, cần cấu hình webhook thật |

---

## 11. Kế hoạch tiếp theo

### Bước 0 — Chuẩn bị
1. Commit các thay đổi (đề xuất 2 commit: sửa hạ tầng thu/đường hầm; N2 + `score.py`), không trailer co-author.
2. Đánh dấu `services/bola-detector/` là legacy hoặc dọn.
3. Bổ sung vào báo cáo §6.1 (hạn chế/ứng viên rò rỉ).
4. Hỏi giảng viên: (a) đổi N2; (b) chấp nhận kết quả âm của nhóm B; (c) tiêu chí IQR.

### Bước 1 — Thu thử 2–3 giờ vào `RESULTS_ROUND` mới
- Thử trên hạ tầng thật: N2 mới có bị khóa tài khoản/rate-limit không.
- Dựng lại bảng v2, đo lại: AUC `n_obj_new` (kỳ vọng tăng so với 0,512), tỉ lệ cửa sổ `benign` của 3 tài khoản
  tấn công (kỳ vọng ≫2%), tỉ lệ request BOLA trong cửa sổ dương (kỳ vọng ≫1–24%).
- Kiểm `xcloud_ratio`/`n_xcloud_pair_new` còn thưa không; thử `score.py once` và `--post` với `incident-analyzer` thật.
- **Tiêu chí đạt (đề xuất, ghi trước khi xem số):** tỉ lệ cửa sổ `benign` của tài khoản tấn công ≥50%;
  không phát sinh khóa tài khoản; AUC `n_obj_new` ở phạm vi người dùng >0,7.
- Nếu không đạt: quay lại cân nhắc phương án thiết kế, không thu 150 giờ.

### Bước 2 — Thu chính thức 150 giờ
- Lưu `tests/runs.jsonl` cũ thành `tests/runs.archive-...jsonl`, tạo sổ mới; đóng băng lại
  `results/<round mới>/FROZEN.sha256`, rồi chạy `RESULTS_ROUND=<mới> TARGET_HOURS=150 bash tests/phaseb_collect_loop.sh` trong tmux.
- Theo dõi sau 2–3 giờ đầu và sau mỗi khúc: trạng thái `valid`, aborted <20%, `non200_pct` thấp, phân bố BOLA
  theo tài khoản và theo thời gian (tránh train chỉ có vài dương).
- Không sửa `ml/*` và `policy/variant-split.yaml` khi đang thu.

### Bước 3 — Phân tích (GD4, 11/2026 tuần 4 – 12/2026 tuần 3)
1. Xem số mẫu dương của `same-user` trước khi đọc bất kỳ recall nào.
2. `features_v2.py` → `evaluate.py` 3 cấu hình: PR-AUC, recall@FPR 1% theo cửa sổ 5 phút, bootstrap CI,
   đối chứng âm, biến thể chưa thấy, `detection_delay`, SHAP.
3. Báo cáo B theo đề cương và B mở rộng (ablation hai phiên bản).
4. Đo lại overhead đầu-cuối ≤20 ms p99 trong cửa sổ sạch (`tests/perf_overhead.py`); đo riêng cross-cloud.
5. Điều tra: 54% sự kiện OPA không gán được user (47% là hop dịch vụ-với-dịch vụ), `lateral_movement` không sinh cửa sổ attack.

### Bước 4 — GD5 (12/2026 tuần 4 – 01/2027)
1. `ml/score.py` ở shadow mode với mô hình A+B đóng gói (`evaluate.py --save-model`), đo false positive thực tế.
2. Nối cảnh báo ML vào `incident-analyzer` (đã có luồng `/alerts` + `/risk-score`, cần kiểm chứng thật).
3. Viết báo cáo khóa luận, demo, bảo vệ; ghi minh bạch các điểm ở §8 và hạn chế (federation SPIFFE, EDR chưa tích hợp,
   L4 NetworkPolicy, thiếu hai họ `large_response`/`lateral_movement`).

---

## 12. Việc cần từ bạn / giảng viên

| Việc | Ai | Vì sao |
|---|---|---|
| Đồng ý thay đổi N2 | Giảng viên | Đổi cách sinh dữ liệu sau khi thấy dữ liệu |
| Chấp nhận kết quả âm của B nếu xảy ra | Giảng viên | Luận điểm trung tâm của đề tài |
| Cấu hình webhook cho `TUNNEL_ALERT_CMD` | Bạn | Để không mất thêm 8 giờ vì đường hầm chết |
| Chọn cách chia commit | Bạn | Đề xuất 2 commit |

---

## Phụ lục — lệnh tham chiếu

```bash
# Kiểm đóng băng
sha256sum -c results/real/FROZEN.sha256
# Dựng bảng đặc trưng v2 (ví dụ)
python3 ml/features_v2.py build --chunks results/<round>/chunks/<c0001>,<c0002> \
        --runs tests/runs.jsonl --out results/<round>/features_v2
# Đánh giá
python3 ml/evaluate.py ...          # xem --help
# Chấm điểm shadow
python3 ml/score.py once --loki http://localhost:13100
python3 ml/score.py loop --post --incident-url http://localhost:8091
```
