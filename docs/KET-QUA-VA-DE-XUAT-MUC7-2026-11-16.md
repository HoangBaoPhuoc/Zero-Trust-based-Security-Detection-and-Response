# Kết quả kiểm chứng B và đề xuất rà soát tiêu chí (Mục 7) — 16/11/2026

Tài liệu để trao đổi với GVHD. Mọi số liệu là **development/thăm dò** trên dữ liệu 150h cũ (biến thể holdout đã được xem
từ trước); không phải xác nhận độc lập. Lệnh và bằng chứng nằm ở các đường dẫn nêu cuối mục.

## 1. Đề cương hiểu BOLA và vai trò của B như thế nào
- Trang 2: BOLA là "người dùng hợp lệ thay mã định danh đối tượng… hoàn toàn bình thường khi quan sát ở tầng HTTP".
- Trang 3: PDP tĩnh xử lý BFLA/lateral/posture; BOLA "chỉ sai ở việc bản ghi cụ thể đó có thuộc về người gọi hay không" nên
  PDP không có cơ sở. Đề tài kiểm chứng "liệu loại nhật ký này có giúp phát hiện hành vi mà chính sách tĩnh không chặn được
  **hay không**" bằng ML trên "chuỗi hành vi giữa các microservice theo thời gian".
- Hệ quả: đưa quan hệ sở hữu vào PDP (B_authz) trái tiền đề; nhánh đó đã **đình chỉ**, BFF live rollback về bản trước.
- Đề cương đặt đây là kiểm định giả thuyết; kết quả "B không giúp" là kết quả hợp lệ (Bước 4, Mục 7).

## 2. Vì sao số liệu cũ "A = 0,98" gây hiểu nhầm
Tập selection của protocol chỉ có 31 cửa sổ dương, toàn biến thể burst (8–10 mã đối tượng/cửa sổ, lành tính tối đa 3).
Không phải lỗi code; A (tách nguồn) tái hiện được. Thêm biến thể slow-drip (1–2 mã đối tượng/cửa sổ) thì A giảm mạnh.
(A cũ lẫn OPA là lỗi thật đã được sửa, nhưng bản lẫn đó đạt thấp, 0,61.)

## 3. Kết quả A vs A+B trên biến thể chưa thấy (slow-drip)
Fit c0001–13 chỉ với dương `train:*`; ngưỡng từ calibration c0015–18 (FPR 1%); test c0019–22. Test slow: 193 cửa sổ dương,
9 lượt, base rate 1,78%. Đối chứng âm (nhãn fit bị xáo): PR-AUC 0,014 (≈ base rate). CI: bootstrap theo khối thời gian.

| Cấu hình | PR-AUC | Recall @FPR 1% (ROC) | ΔPR-AUC so với | CI95 |
|---|---:|---:|---|---|
| luật ngưỡng `n_obj` | 0,080 | 0,03 | | |
| **A** (đề cương) | 0,636 | 0,71 | | |
| A+B_CORE (đề cương) | 0,614 | 0,66 | A | **[−0,047; −0,0005]** |
| A+B_CORE+B_CONTEXT | 0,621 | 0,68 | A | [−0,048; +0,017] |
| A+B đồ thị theo request | 0,512 | 0,44 | A | [−0,228; −0,025] |
| A+B quan hệ workload–object (mở rộng) | 0,887 | 0,89 | A | **[+0,140; +0,407]** |
| A_strong (A + lịch sử đối tượng HTTP) | 0,964 | 0,94 | | |
| A_strong+B_CORE | 0,976 | 1,00 | A_strong | **[+0,003; +0,028]** |
| A_strong+B quan hệ | 0,978 | 0,995 | A_strong | [+0,0035; +0,026] |

Trên biến thể burst đã thấy, A đã 0,979 và mọi CI của B đều chạm 0.
Lưu ý: FPR thực trên test của các mô hình mạnh là 1,3–1,7% (ngưỡng calibration lệch) nên cột recall dùng đường ROC.

**Đọc kết quả (thận trọng):**
1. Với A đúng định nghĩa đề cương, **B_CORE làm kém hơn** (CI âm). Tiêu chí "A+B vượt A, CI dương" không đạt bằng B_CORE.
2. B quan hệ (cặp workload × đối tượng/route, vẫn từ OPA/SPIFFE) vượt A rõ rệt. Nhưng A_strong cũng đạt mức tương đương, tức
   phần lớn gain có thể là lịch sử đối tượng HTTP, không riêng Zero Trust.
3. **Đính chính:** mục này từng ghi "A_strong+B_CORE tăng +0,012 với CI dương". Khi chạy thêm 2 mốc chia thời gian,
   kết quả **không bền** (xem mục 3b): có mốc CI dương, có mốc CI âm rõ. Không dùng nó làm bằng chứng.

### 3b. Độ bền qua 3 mốc chia thời gian (slow-drip chưa thấy; ΔPR-AUC, CI95)
| So sánh | primary (c19–22) | earlier (c15–18) | middle (c17–20) |
|---|---|---|---|
| A+B_CORE − A | [−0,047; −0,0] | [−0,010; +0,005] | [−0,031; +0,014] |
| **A+B_PLUS − A** | **[+0,136; +0,410]** | **[+0,306; +0,605]** | **[+0,198; +0,467]** |
| A_strong+B_CORE − A_strong | [+0,003; +0,028] | [−0,143; −0,057] | [−0,031; +0,012] |
| A_strong+B_PLUS − A_strong | [+0,002; +0,031] | [+0,002; +0,028] | [−0,011; +0,019] |
Recall @FPR 1% của A+B_PLUS: 0,91 / 0,96 / 0,95 (A: 0,71 / 0,45 / 0,67). Đối chứng âm ≈ base rate ở cả 3 mốc.
B_PLUS = B_CORE + 5 cột quan hệ cặp-workload × tài nguyên được yêu cầu (đều từ decision log OPA).
Kết luận bền: **B_CORE không bao giờ vượt A; B_PLUS vượt A ở cả 3 mốc; so với A_strong chỉ tăng nhỏ/không nhất quán.**

## 4. Hai kiểm tra bổ sung
- **Thực thể workload + hop east-west** (`ml/workload_entity_experiment.py`; 2.109 cửa sổ, 714 dương): trên bff/waf/edge-gateway,
  B hoặc hằng số hoặc AUC 0,51–0,53 (ngẫu nhiên). Các hop east-west (community→identity, workshop→identity; 25% sự kiện OPA,
  đều là `POST /identity/api/auth/verify`) mang request ID riêng nên **không thể gắn với lượt tấn công** nếu không có
  propagation; chúng không phải nguồn tín hiệu BOLA.
- **Kịch bản BOLA có hop nội bộ mang đối tượng** (`results/east-west-probe-20261116/`): `POST contact_mechanic` với VIN của
  nạn nhân trả 200 (không kiểm sở hữu VIN). Hop `workshop→workshop` mang đúng `vin` nạn nhân, gán cho kẻ tấn công, PDP cho qua.
  Cặp (nguồn,đích) không đổi nên B_CORE vẫn không phân biệt; chỉ đặc trưng gắn đối tượng vào cạnh mới thấy khác. Đây là kịch bản
  nên đưa vào đợt thu mới để có BOLA ở mức dịch vụ sát ví dụ "Order" của đề cương.

- **Kiểm tra độc lập cách tính B_CORE** (`ml/audit_b_core_independent.py`): viết lại riêng từ log OPA thô (parse, gom nhóm,
  khử trùng, phép tính) rồi đối chiếu 3.766 cửa sổ của chunk c0021 với bảng đặc trưng. **0 lệch** ở `b_n_dst`, `b_n_pair`,
  `b_pdp_deny_count`, `b_pdp_deny_rate`, `b_xcloud_ratio`. Hai cột cần lịch sử liên chunk (`*_new_entity`) chưa được tái tính.
  Vậy B_CORE được tính đúng như định nghĩa; việc nó không phân biệt được BOLA là do bản chất đặc trưng, không phải bug cài đặt.

- **Kiểm tra độc lập nhãn và cột A** (`ml/audit_labels_and_a_independent.py`, chunk c0021, 3.766 cửa sổ; đọc lại log Envoy/OPA thô và
  `tests/runs.jsonl`, không dùng `RunIndex`/`label_window`): **nhãn khớp hoàn toàn** (94 cửa sổ dương BOLA đều khớp, 3.672 cửa sổ
  còn lại đều không có lời gọi tấn công; 0 bất đồng ở cả hai chiều). Cột A: `n_req` lệch +1 ở 29 cửa sổ (0,8%) và `pct_4xx` ở 22,
  đều nằm sát biên cửa sổ: pipeline đếm mỗi request một lần tại bản ghi sớm nhất (thiết kế đã khai báo), phép kiểm đếm lại theo
  từng cửa sổ nên dư 1 ở biên. Không phải lỗi.

## 5. Đối chiếu tiêu chí (development, chưa xác nhận)
| Tiêu chí | A+B_CORE (A đề cương) | A_strong+B_CORE |
|---|---|---|
| recall ≥0,80 @FPR 1% | burst 0,98 đạt; slow 0,66 **chưa** | 1,00 đạt |
| ΔPR-AUC so với A CI dương | **không** (B_CORE); **có ở 3/3 mốc** với B_PLUS | không nhất quán |
| recall ≥0,70 biến thể chưa thấy | 0,66 **chưa** | 1,00 đạt |
| đối chứng âm ≈ base rate | đạt | đạt |

## 6. Đề xuất để chốt với GVHD trước khi thu dữ liệu xác nhận
1. **Định nghĩa A một lần, khóa trước:** đề cương nêu "mã đối tượng chưa từng thuộc tập truy cập của người dùng" (vốn là lịch
   sử). Quyết định rõ A có gồm lịch sử đối tượng HTTP (A_strong) hay không; báo cả hai, chọn trước, không chọn lại sau.
2. **Tập test chính phải có biến thể chưa thấy (slow-drip, kịch bản foreign-VIN)**, không chỉ burst.
3. **B:** giữ B_CORE làm B chính theo đề cương; B quan hệ là mở rộng có tên riêng (cần GVHD đồng ý). Không dùng quan hệ sở hữu.
4. **Nếu sau xác nhận B_CORE vẫn không vượt A:** báo kết quả âm theo Bước 4 và rà soát tiêu chí theo Mục 7; giá trị Zero Trust
   vẫn được chứng minh ở các tiêu chí hạ tầng, attribution, overhead, shadow.
5. Thu mới theo protocol v4.1 (đã có ghép callback và executor), thêm kịch bản foreign-VIN, giữ hop east-west với attribution
   đã kiểm; cần ≥100 lượt độc lập, ≥150h nền qua QA.

## Bằng chứng
`results/slowdrip-eval-20261116/report.json` (`ml/slowdrip_evaluation.py`), `results/workload-entity-20261116/separation.json`
(`ml/workload_entity_experiment.py`), `results/east-west-probe-20261116/`, `results/b-authz-rollout-20261116/` (rollout/rollback),
`docs/B-AUTHZ-BOLA-2026-11-16.md` (nhánh đình chỉ).
