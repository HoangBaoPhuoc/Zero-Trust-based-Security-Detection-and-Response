# Báo cáo thực trạng dữ liệu và các vấn đề đang gặp phải — cổng 2 giờ (gate4)

Ngày thực hiện: 28/10/2026 (07:01Z – 09:51Z). Nhánh: `feat/phase-c-freeze-gate2`.

Nguồn số liệu: `~/gate4h.log`, `results/gate4/c4/eval/eval_report.md`, `results/gate4/c4/features_v2/`, `tests/runs.gate4.jsonl`, `results/gate4/n1`, `results/gate4/n2`. Mọi con số trong báo cáo lấy trực tiếp từ các file này; chỗ nào là suy luận, báo cáo ghi rõ.

---

## 1. Mục đích và bối cảnh

Đề cương (mục 6, Bước 3–4) yêu cầu sinh dữ liệu thật với tối thiểu **100 lượt tấn công độc lập** và **150 giờ lưu lượng nền**, rồi huấn luyện XGBoost cho ba cấu hình (baseline ngưỡng, nhóm A, nhóm A+B) và đánh giá bằng PR-AUC, recall tại FPR 1%, CI bootstrap, đối chứng âm, biến thể chưa thấy, SHAP.

Trước khi sinh dữ liệu thật, nhóm chạy một **cổng thử 2 giờ** để kiểm tra: (1) hạ tầng sinh log và gắn nhãn chạy đúng, (2) pipeline đặc trưng và đánh giá chạy trọn vẹn, (3) thiết kế dữ liệu có đủ khả năng phân biệt tấn công hay không.

Lịch sử các vòng cổng:

| Vòng | Kết quả |
|---|---|
| gate2 (27/10) | `VERDICT: NO_RULE_TIE`: mô hình không tốt hơn luật `deny_count>0`. Chưa từng tạo ra `eval_report.md` |
| gate3 (28/10, 04:39Z) | Bị kill sau khoảng 48 phút, chạy được 5/25 biến thể, chưa chạy phân tích |
| **gate4 (28/10, 07:01Z)** | Chạy trọn vẹn, `GATE_EXIT=0`, `VERDICT: GO`. Đối tượng của báo cáo này |

---

## 2. Thực trạng dữ liệu của gate4

### 2.1 Quy mô

| Hạng mục | Giá trị | So với yêu cầu đề cương |
|---|---|---|
| Thời gian cửa sổ cổng | 2 giờ (7200 giây), chia 6 khúc | Cần ≥150 giờ nền: gate4 chỉ bằng khoảng 1,3% |
| Lượt tấn công (`runs.gate4.jsonl`) | 25 lượt, trong đó 2 lượt bị abort | Cần ≥100 lượt độc lập |
| Lượt BOLA | **8** (4 train `burst`, 4 holdout `slow_drip`) | Cần ≥100 (BOLA là mục tiêu ML) |
| Sự kiện nhiễu lành tính (N2) | 210 sự kiện | — |
| Yêu cầu N1 (người dùng nền) | 13.685 dòng | — |
| Yêu cầu N2 (nhiễu lành tính) | 970 dòng | — |
| Tổng sự kiện log sau chuẩn hóa | 206.600 (OPA: 73.235) | — |
| Số cửa sổ đặc trưng (300 giây, bước 60 giây) | 3.864 | — |
| Số entity | 291 (workload 3.179 cửa sổ, user 685 cửa sổ) | — |

Phân bố lượt tấn công:

| Họ | Train | Holdout | Ghi chú |
|---|---|---|---|
| bola | 4 | 4 | Kẻ tấn công: `testuser01` ×3, `testuser02` ×3, `merchant01` ×2 |
| bfla | 2 | 2 | |
| brute_force | 2 | 2 | |
| large_response | 2 | 2 bị **abort** | Ngoài phạm vi ML của đề cương |
| lateral_movement | 1 | 1 | **Không sinh cửa sổ attack nào** trong bảng đặc trưng (xem mục 5.6) |
| access_denied_spike | 1 | 1 | |
| privilege_escalation | 1 | 0 | |

### 2.2 Nhãn

Toàn bộ 3.864 cửa sổ: `benign` 3.435, `benign_noise` 296, `attack` 117, `attack_idle` 16.

Cửa sổ attack theo họ: bola 53, brute_force 23, bfla 19, access_denied_spike 12, large_response 7, privilege_escalation 3, lateral_movement 0.

Cửa sổ attack BOLA theo biến thể:

| Biến thể | attack | attack_idle |
|---|---|---|
| train:bola_burst_lo / lo3 / hi / hi8 | 5 / 5 / 5 / 5 | 0 / 1 / 1 / 5 |
| holdout:bola_slowdrip_lo / lo3 / hi / hi8 | 10 / 8 / 8 / 7 | 2 / 0 / 2 / 1 |

Cửa sổ BOLA theo khúc thời gian (dùng chia train/val/buffer/test):

| Khúc | c0001 | c0002 | c0003 | c0004 | c0005 | c0006 |
|---|---|---|---|---|---|---|
| attack (mọi họ) | 26 | 25 | 23 | 18 | 25 | **0** |
| Vai trò | train | train | val | buffer | test | test |

### 2.3 Chất lượng gán danh tính cho log OPA

Trong tổng 73.235 sự kiện OPA, **39.308 (khoảng 54%) không gán được user** (`user_from_none`); phần còn lại gán qua cookie hoặc JWT. Tức hơn một nửa quyết định ủy quyền không gắn được với người dùng cụ thể, ảnh hưởng đến các đặc trưng gắn người dùng với đối tượng và với quyết định PDP.

---

## 3. Kết quả đánh giá mô hình (từ `eval_report.md`)

Chia thời gian: train = c0001–c0002, val = c0003, buffer = c0004, test = c0005–c0006. Ngưỡng chọn trên validation.

Số mẫu dương sau khi lọc của `evaluate.py`:

| Tập | Cửa sổ (`all`) | Dương | Số lượt dương |
|---|---|---|---|
| train | 543 | **10** | **1** |
| val | 375 | 5 | 1 |
| test | 822 | 25 | 4 |

(Bảng đặc trưng có 15 cửa sổ BOLA ở c0001–c0002 nhưng đánh giá chỉ giữ 10; chênh lệch này, có thể do `warmup` 600 giây và lọc `evaluate.py`, chưa được kiểm tra.)

### 3.1 Phạm vi `all`

| Cấu hình | PR-AUC | Recall@ngưỡng val | FPR@ngưỡng val |
|---|---|---|---|
| baseline `deny_rate` | 0,0917 | — | — |
| baseline `n_obj_new` | 0,0832 | — | — |
| A | 0,9728 | 0,96 | 0,0063 |
| A+B | 0,9446 | 0,92 | 0,0063 |

Tiêu chí đề cương:
- recall A+B ≥0,80 tại FPR 1%: 0,92 → **ĐẠT**
- A+B vượt baseline (CI không chứa 0): [0,46; 0,92] → **ĐẠT**
- đối chứng âm xấp xỉ base rate: 0,0216 so với 0,0304 → **ĐẠT**
- A+B vượt A: CI [−0,0624; 0,0] → **CHƯA ĐẠT**
- recall trên biến thể chưa thấy ≥0,70: không đủ mẫu dương để tách train/holdout

### 3.2 Phạm vi `user` (loại đường tắt theo loại entity)

| Cấu hình | PR-AUC | Recall@ngưỡng val | FPR@ngưỡng val |
|---|---|---|---|
| baseline `deny_rate` | 0,1677 | — | — |
| baseline `n_obj_new` | 0,9648 | — | — |
| A | 0,9739 | 0,96 | 0,0164 |
| A+B | 0,9693 | 0,96 | 0,0219 |

A+B vượt A: CI [−0,0145; 0,0007] → CHƯA ĐẠT. A+B vượt baseline `n_obj_new`: CI [0,0; 0,0222] → CHƯA ĐẠT. Đối chứng âm 0,2915 so với base rate 0,1202 → CHƯA ĐẠT.

### 3.3 Phạm vi `same-user` (khó nhất)

| Cấu hình | PR-AUC | Recall@ngưỡng val | FPR@ngưỡng val |
|---|---|---|---|
| baseline `deny_rate` | 0,1699 | — | — |
| baseline `n_obj_new` | 0,967 | — | — |
| A | 0,9792 | 0,96 | **0,0678** |
| A+B | 0,9693 | 0,96 | **0,0254** |

A+B vượt A: CI [−0,0271; 0,0] → CHƯA ĐẠT. A+B vượt baseline: CI [0,0; 0,0141] → CHƯA ĐẠT. Đối chứng âm 0,422 so với base rate 0,1748 → CHƯA ĐẠT.

Điểm đáng chú ý: ở cùng recall 0,96, FPR của A+B (2,5%) thấp hơn A (6,8%). Đây là dấu hiệu nghiêng về nhóm B, nhưng mẫu rất nhỏ và chưa có kiểm định thống kê.

### 3.4 Ý nghĩa của `VERDICT: GO`

`phaseb_gate.py` chỉ yêu cầu mô hình "phân biệt được nhưng không hoàn hảo" và tốt hơn luật `deny_count>0`. Đây là chuẩn thấp hơn baseline ngưỡng của đề cương, không thay thế được các tiêu chí ở mục 3.1–3.3.

---

## 4. Phân tích nhóm B (đặc trưng chỉ có ở môi trường Zero Trust)

AUC từng đặc trưng, so cửa sổ BOLA (53) với nền cùng user (gồm 296 cửa sổ `benign_noise`):

| Đặc trưng | Nhóm | AUC (`same-user`) | Ghi chú |
|---|---|---|---|
| `n_obj_new` | A | 0,978 | Đặc trưng chủ lực |
| `frac_obj_new` | A | 0,959 | |
| `n_obj` | A | 0,924 | |
| `n_dst`, `n_pair` | B | 0,563 | Gần như không có tín hiệu |
| `n_pair_new`, `n_xcloud_pair_new` | B | 0,511 / 0,513 | Không có |
| `deny_count`, `deny_rate` | B | 0,446 / 0,434 | Không có |
| `posture_bad` | B | 0,490 | Không có |
| `xcloud_ratio` | B | **0,760** | Tín hiệu duy nhất còn lại, chưa rõ nguồn gốc |
| `stepup_present` | B | không tính được | Luôn bằng 0 trong phạm vi này |

Nguyên nhân gốc (suy luận có căn cứ trong đề cương): BOLA dùng tài khoản hợp lệ, gọi đúng endpoint được phép, chỉ thay mã đối tượng. PDP cho phép toàn bộ nên cặp gọi, số đích và tỷ lệ từ chối không thay đổi. Phần "Đặt vấn đề" của đề cương nêu đúng đặc điểm này.

Các đặc trưng B có AUC cao ở phạm vi `all` (ví dụ `n_dst` 0,966) chỉ là đường tắt theo loại entity (workload so với user): khi chỉ xét user, `n_dst` rơi về 0,55.

Lý do A+B không vượt A, theo thứ tự quan trọng:
1. **A đã gần chạm trần** (PR-AUC 0,97), còn khoảng 0,03 để cải thiện, quá nhỏ để CI loại được 0 với 25 mẫu dương từ 4 lượt.
2. **B không mang thông tin mới cho BOLA** (bảng trên).
3. **Train quá nhỏ**: 10 mẫu dương từ 1 lượt; thêm 9 đặc trưng gần như nhiễu dễ gây overfit, khớp với A+B thấp hơn A một chút ở phạm vi `all`.

Kết luận thận trọng: dữ liệu này chưa đủ mạnh để chứng minh nhóm B có ích hay vô ích.

Một kết luận sơ bộ đã bị cải chính trong quá trình phân tích: ban đầu `deny_count` có AUC 0,88 đến 0,90 vì phép đo loại `benign_noise` khỏi nền; khi đưa vào, AUC rơi xuống dưới 0,5. Giả thuyết "cửa sổ BOLA bị lẫn lượt tấn công khác của cùng tài khoản" cũng bị bác (36/42 cửa sổ BOLA có deny không chồng lên lượt nào khác). Vì sao cửa sổ BOLA vẫn có deny (trung bình 19) chưa được giải thích; giả thuyết còn lại là nhiễu N2 chạy song song cùng tài khoản, chưa kiểm tra.

---

## 5. Các vấn đề đang gặp phải

### 5.1 Thiếu quy mô dữ liệu (nghiêm trọng, đã biết trước)
8 lượt BOLA so với yêu cầu 100; 2 giờ so với 150 giờ nền. Đây là giới hạn của một cổng thử, nhưng nó chặn việc kết luận thống kê và việc tách biến thể train/holdout.

### 5.2 Phân bố lượt BOLA không đều qua các khúc thời gian (nghiêm trọng)
Train chỉ có 1 lượt dương; khúc cuối c0006 không có cửa sổ attack nào. Với dữ liệu thật cần phân bố đều lượt tấn công qua toàn bộ thời gian thu thập, nếu không mô hình học từ vài lượt và kiểm trên vài lượt khác.

### 5.3 Nhóm B không chứng minh được đóng góp (cần quyết định hướng nghiên cứu)
Xem mục 4. Đây là luận điểm trung tâm của đề tài. Có hai hướng, **không phải việc tự sửa được**:
- Giữ nguyên B đúng đề cương và báo cáo trung thực kết quả ablation (khuyến nghị).
- Thêm đặc trưng B mới (ví dụ gắn danh tính với mã đối tượng ở cấp quyết định ủy quyền). Theo đề cương, đặc trưng "người dùng gắn mã đối tượng" thuộc nhóm A, nên hướng này lệch định nghĩa nhóm A/B; nếu làm phải hỏi giảng viên hướng dẫn, ghi rõ là bản sửa đổi, và đóng băng mã **trước** khi sinh dữ liệu thật. Dữ liệu gate4 chỉ để phát triển, không dùng để kết luận cuối (tham chiếu [17] Arp và cộng sự trong đề cương).

### 5.4 Baseline quá mạnh và đối chứng âm lệch ở phạm vi `same-user`
Luật ngưỡng trên `n_obj_new` đạt PR-AUC 0,967, ngang A+B (0,969). Đối chứng âm 0,29 đến 0,42 so với base rate 0,12 đến 0,17. Điều này cho thấy mô hình có thể đang học đường tắt hoặc mẫu quá ít; chưa phân biệt được hai khả năng.

### 5.5 Gán danh tính user cho log OPA còn yếu
54% sự kiện OPA không gán được user (mục 2.3). Soát rò rỉ còn gắn cờ 19 định danh và 36 path/tiền tố (các đặc trưng dạng path đã bị bỏ theo quy tắc của pipeline).

### 5.6 Cửa sổ lateral_movement không được gắn nhãn attack
Hai lượt `lateral_movement` (train và holdout) đều có trạng thái `attack` trong `runs.gate4.jsonl` nhưng bảng đặc trưng không có cửa sổ attack nào thuộc họ này. Chưa tìm ra nguyên nhân (có thể do kẻ tấn công là workload không nằm trong tập entity gắn nhãn). Họ này không thuộc mục tiêu ML của đề cương nhưng ảnh hưởng đến kiểm chứng "toàn bộ lateral movement bị chặn tại PDP" ở mục Kết quả mong đợi.

### 5.7 Lỗi vận hành đã xử lý trong lượt này

| # | Vấn đề | Nguyên nhân | Xử lý |
|---|---|---|---|
| 1 | gate3 bị kill sau khoảng 48 phút | SSH timeout lúc 05:27Z gửi SIGHUP cho job foreground | `trap '' HUP` trong `tests/run_gate2h.sh`; chạy trong tmux. Chưa thử ngắt SSH thật |
| 2 | `seed_posts` đạt 14/15 (`victim01` lỗi 401) | 401 thoáng qua lúc N1 vừa khởi động | Thử lại 3 lần trong `tests/phaseb_seed_posts.sh`; gate4 đạt 15/15 |
| 3 | Lỗi `seed_posts` bị bỏ qua lặng lẽ | `run_gate2h.sh` không kiểm tra mã thoát | Thêm cảnh báo; quyết định vẫn do `seed_verify` (đếm chủ xe thật) |
| 4 | Phép đo nhịp BOLA báo FAIL | Lời gọi nền của N1 (cùng path `/vehicle/location`, log envoy không có danh tính) lọt vào cửa sổ đo làm lệch stdev của burst | Đổi tiêu chí sang IQR trong `tests/phaseb_pace_accept.py`. Chạy lại trên số liệu gate4 thì đạt (IQR burst 0,125, slow_drip 7,66) |

Lưu ý minh bạch về dòng 4 của bảng trên: tiêu chí được đổi **sau khi** thấy FAIL. Lập luận có căn cứ (median cách nhau khoảng 29 lần: 0,70 giây so với 20,5 giây), nhưng báo cáo khóa luận cần ghi rõ.

### 5.8 Vấn đề đã ghi nhận, cố ý không sửa
- **2 lượt `large_response` `slow_drip` bị abort** (`exfil_slow_12`, `exfil_slow_20`). Nguyên nhân suy ra từ log, chưa kiểm chứng trực tiếp: bài 150KB bị bài mới của N1 đẩy khỏi top-3 của `posts/recent`. Họ này ngoài phạm vi ML (`ml/evaluate.py:73` loại mọi họ khác BOLA), nên bản sửa đã bị hoàn tác.
- **Coupon `TRAC075` cạn**: giới hạn của crAPI (mỗi tài khoản nhận 1 lần), mã đã xử lý có chủ đích.
- Phép đo nhịp của `large_response` cũng báo "chưa đạt nhịp" do hai lý do trên; không ảnh hưởng ML.

---

## 6. Việc cần làm tiếp theo (đề xuất, theo thứ tự)

1. Hỏi giảng viên hướng dẫn về hướng xử lý nhóm B (mục 5.3) **trước** khi sinh dữ liệu thật.
2. Điều chỉnh lịch chiến dịch để lượt BOLA phân bố đều qua toàn bộ thời gian thu thập và đạt ngưỡng 100 lượt.
3. Điều tra nguồn gốc `xcloud_ratio` (AUC 0,76): xác định đây là tín hiệu BOLA thật hay hệ quả của định tuyến giữa hai cloud.
4. Điều tra vì sao cửa sổ BOLA có deny và vì sao `lateral_movement` không sinh cửa sổ attack.
5. Kiểm tra lại gán danh tính user cho log OPA (54% thiếu).
6. Đánh giá trên tập khó hơn (biến thể chưa thấy, `same-user`) với đủ mẫu dương, nơi A không còn gần 1,0 và B mới có chỗ tạo khác biệt.

---

## 7. Trạng thái mã nguồn

Các sửa đổi mã của gate4 (`tests/run_gate2h.sh`, `tests/phaseb_seed_posts.sh`, `tests/phaseb_pace_accept.py`) chưa nằm trong commit chứa báo cáo này và chỉ qua kiểm tra cú pháp (`bash -n`, `py_compile`). `tests/runs.gate4.jsonl` là dữ liệu của lượt chạy và cũng chưa được commit.
