# A04 correlation callback và A07 executor confirmation — 16/11/2026

Phạm vi: code và test offline, chưa chạy collector/executor trên lab và chưa tạo dữ liệu mới.
Bản phát hành: `docs/REMEDIATION-V4-1-2026-11-16.sha256` (runner `scripts/run_thesis_collection_v4_1.sh`).
Manifest V4 giữ nguyên làm lịch sử; ba file bị sửa (`features.py`, `request_origin_labels.py`,
`thesis_collection_v4.py`) nên manifest V4 cố ý không còn khớp.

## A04 — callback `receive_report` không có correlation ID cha

**Nguyên nhân (đọc source workshop đã triển khai):** `ContactMechanicView.post` gọi đồng bộ
`requests.get(mechanic_api, params=request_data, headers={"Authorization": ...})`. Callback
mang nguyên payload tạo report trong query và chuyển tiếp Authorization (nên cùng entity),
nhưng không chuyển `x-request-id`; Envoy đặt ID mới. Vì vậy không thể ghép bằng ID.

**Cách ghép (`ml/callback_correlation.py`)** — chỉ gán callback cho parent trong ledger khi đồng thời:
1. cùng entity, GET đúng route `receive_report`;
2. query khớp *chính xác* payload tạo report (không thiếu/thừa/lặp key);
3. thời điểm callback nằm trong khoảng [start, end] của parent (±2 s lệch đồng hồ) — điều kiện cần
   vì parent chờ callback xong mới trả lời;
4. đúng một parent thỏa 1–3. Nhiều ứng viên → `ambiguous`; không có → `unmatched`; cả hai vẫn là unknown.

Không bao giờ gán chỉ vì gần nhau về thời gian. Kiểm trên log thật của probe 16/11
(`results/callback-fix-20261116/workflow-probe`, payload dựng lại từ code probe, không từ query callback):
2/2 callback gán đúng parent.

**Thay đổi:**
- Collector v4 thêm token ngẫu nhiên vào `problem_details` ở request tạo report (setup, cùng cơ chế cho mọi
  arm, không vào feature) để (entity, payload) duy nhất. `problem_details` giới hạn 500 ký tự; token ~14.
  `replay` từ chối payload trùng.
- `RequestLabels`: callback đã ghép thừa hưởng ngữ cảnh parent (setup → loại có lý do rõ; nền hợp lệ → không
  làm mất cửa sổ benign). Callback không ghép được tính riêng (`callback_unmatched/ambiguous`). Thêm bộ đếm
  `attack_window_with_excluded_context/unknown_context` để thấy lệch chọn mẫu: cửa sổ dương vẫn giữ theo
  đề cương, cửa sổ benign thì bị loại — phải báo cáo, không giấu.
- `features.build` (protocol 4) ghi `callback-correlation.json` và **dừng** nếu: có creation 200 mà không
  thấy callback, có callback không có parent, callback mơ hồ hoặc thiếu request ID.

**Giới hạn:** đây là phép ghép nội dung + khoảng thời gian, không phải distributed tracing (workshop không
truyền trace header). Chưa có callback của nền đa workflow: mọi generator nền có tạo report phải ghi dòng
ledger kèm `creation_payload`, nếu không dataset bị từ chối (đúng ý). Chưa chạy collector v4.1 trên lab,
nên chưa biết token có phát sinh vấn đề runtime nào khác.

## A07 — executor và acceptance cho confirmation

`ml/confirmation_executor.py` (không sửa `bola_experiment.py` để không đổi hash bundle):
- `run`: thực thi các unit đã freeze đúng giờ qua adapter `module:function`; ledger nối băng hash,
  fsync từng dòng. Unit lỗi/abort/quá hạn/bỏ lỡ chỉ được ghi lại, **không retry, không thay thế, không bù**.
- `accept`: đối soát ledger và ledger chunk nền với plan; ghi `sampling-acceptance.json` (+sha256) kể cả
  khi trượt. Một unit chỉ tính khi: trong cửa sổ đã khai báo, QA đạt, mọi reset khai báo = True, episode
  không dùng lại; đủ ≥100 unit verified, có unit holdout, khoảng đệm thực tế theo actor ≥ buffer, nền
  ≥150 giờ là *hợp* các chunk hợp lệ nằm trong khoảng nền đã khai báo và khai báo đúng `scenario_mix`.
- `confirm`: chỉ chạy `bola_experiment.confirm` khi acceptance đạt và nguyên vẹn (hash freeze/ledger/chunks),
  bundle đúng là model đã freeze cùng plan, dataset không có episode/pair ngoài các unit đã verify.
  Báo cáo ghi `confirmation_sampling_preregistered=True`, nhưng `proposal_acceptance_established` vẫn False.

**Giới hạn:** acceptance chứng minh lịch thực tế khớp preregistration, *không* chứng minh độc lập thống kê
ngoài reset đã khai báo, availability theo arrival-time, hay A+B > A. Adapter nối với collector live chưa
được viết/chạy; test dùng đồng hồ giả. Cần chunk ledger nền có `scenario_mix` — generator hiện tại chưa ghi
trường này.

## Kiểm thử

`tests/test_callback_correlation.py` (14) và `tests/test_confirmation_executor.py` (9); toàn bộ suite
172 test đạt. Các test không thay thế một lần chạy live.
