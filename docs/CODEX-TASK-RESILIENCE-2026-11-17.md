# Giao việc cho Codex (lần 2): bộ nền chịu lỗi cho đợt thu 7 ngày — 17/11/2026

Nói với Codex: **"Đọc docs/CODEX-TASK-RESILIENCE-2026-11-17.md và làm theo."** Quy tắc giống `docs/CODEX-TASK-BACKGROUND-RUNNER-2026-11-17.md`
(chỉ sửa/tạo `tests/campaign_background_v5.py`, `tests/campaign_chunks_v5.py`, test của chúng và tài liệu của chúng; không đụng `ml/`, policy, BFF,
`tests/campaign_plan_v5.py`, `tests/campaign_adapter_v5.py`, `docs/PREREGISTRATION*`, `docs/PHU-LUC*`; không triển khai gì lên cluster; không tự chạy đợt thu).

## Vấn đề
Đợt thu thật dài ~168 giờ (28 chunk × 6 giờ). Bản hiện tại **dừng cả chiến dịch ở chunk lỗi đầu tiên**. Đề cương cần ≥150 giờ nền **hợp lệ** nên cửa sổ kế
hoạch (172 giờ) chỉ dư khoảng 3 chunk. Một sự cố nhỏ (một lần 401, Loki chậm, đường hầm k8s rớt vài phút) không được phép làm mất cả đợt.

## Yêu cầu
1. **Chunk lỗi không dừng chiến dịch.** Ghi dòng `status="invalid"` kèm `reason` (như hiện tại), **không** tính vào giờ hợp lệ, rồi tiếp tục chunk kế.
   Dừng hẳn chỉ khi: 3 chunk lỗi **liên tiếp**, hoặc cụm không truy cập được liên tục > 30 phút, hoặc nhận SIGTERM/SIGINT.
2. **Tự khởi động lại worker** khi một worker dừng vì lỗi tạm thời (401 ngoài danh sách, timeout, curl lỗi): đăng nhập lại, thử lại tối đa 3 lần với lùi dần;
   mỗi lần khởi động lại ghi một dòng vào `restarts.jsonl` (actor, thời điểm, lý do). Chunk chứa lần khởi động lại vẫn phải qua đủ QA cũ (khoảng trống ≤ 300 giây
   toàn cục, own-list ≤ 1 giờ/actor, coverage ≥ 0,95); nếu không đạt thì `invalid`.
3. **Chịu đường hầm rớt ngắn:** nếu `kubectl`/Loki/BFF không trả lời, chờ và thử lại tối đa 30 phút (lùi dần), ghi `outages.jsonl`; hết hạn thì dừng.
4. **Heartbeat:** ghi `heartbeat.json` (thời điểm, chunk hiện tại, số request/giờ, số worker sống, lỗi gần nhất) mỗi 30 giây, để người dùng kiểm tra bằng một lệnh.
5. **Chạy lại sau khi tiến trình chết (SIGKILL/mất điện):** thêm `python3 tests/campaign_background_v5.py run --continue-from <out_cũ> --out <out_mới>`:
   không sửa `<out_cũ>`; chunk dở dang của `<out_cũ>` được coi là invalid; `<out_mới>` có chunk đánh số tiếp. Thêm
   `python3 tests/campaign_chunks_v5.py merge --out merged-chunks.jsonl <out_cũ>/chunks.jsonl <out_mới>/chunks.jsonl` (nối các sổ, từ chối trùng `chunk_id`
   hoặc khoảng thời gian chồng nhau), đầu ra là đầu vào của `ml/confirmation_executor.py accept --chunks`.
6. **`--hours` mặc định 168** (28 chunk × 6 giờ). Dry-run in đúng số này.
7. **Không nới QA** để chunk “đạt” cho dễ: mọi ngưỡng giữ nguyên. Chỉ thay đổi cách phản ứng khi lỗi.
8. Test với đồng hồ/ client giả cho từng điểm trên (chunk lỗi rồi chunk tốt vẫn chạy tiếp; 3 lỗi liên tiếp thì dừng; worker chết được khởi động lại và ghi
   `restarts.jsonl`; outage < 30 phút được vượt qua, > 30 phút dừng; merge từ chối chồng nhau). Toàn suite phải đạt (hiện 254 test).

## Báo lại
Danh sách file sửa, test mới, mọi điểm chưa kiểm chứng. Không chạy live. Nếu một yêu cầu xung đột với QA hiện có thì dừng và hỏi.

## 9. Bug thật tìm thấy khi chạy live (ưu tiên cao nhất, sửa TRƯỚC các mục khác)
Lượt thử ghép 17/11 (nền 4 actor, 55 phút, Loki thật): mọi chunk bị `invalid` với `operation_failed:JSONDecodeError` + `export_incomplete`, coverage = 0.
Nguyên nhân (đã đo bằng Loki thật, cửa sổ 10 phút): luồng `envoy-access` chứa **dòng không phải JSON do chính sidecar Istio ghi**, khoảng 4% số dòng
(132/3475), dạng `2026-11-17T08:30:29.266762Z<TAB>info<TAB>xdsproxy<TAB>connected to delta upstream ...`. `safe_export` fail closed trên mọi dòng không phải JSON
nên toàn bộ chunk hỏng. Các luồng `opa-decisions` (4114 dòng) và `bff-audit` (18 dòng) đều là JSON.
Yêu cầu:
- Chỉ trong luồng `envoy-access`, **bỏ** (không ghi) các dòng khớp **đúng** mẫu log vận hành của proxy: `^\d{4}-\d{2}-\d{2}T[\d:.]+Z\t(info|warn|warning|error|debug)\t[\w.-]+\t`.
  Đây là log vận hành của sidecar (xDS, cấu hình), không phải request, và không mang thông tin phiên.
- Ghi vào `export-audit.json` của chunk: số dòng bị bỏ theo luồng, và sha256 của danh sách dòng bị bỏ (để kiểm sau). Không ghi nội dung dòng.
- **Giữ fail closed** cho mọi dòng không phải JSON mà KHÔNG khớp mẫu trên, và cho mọi dòng không phải JSON ở các luồng khác (`opa-decisions`, `bff-audit`).
- Test: dòng xdsproxy bị bỏ và được đếm; dòng không-JSON lạ trong `envoy-access` vẫn làm export fail; dòng không-JSON trong `opa-decisions` vẫn fail.
- Sau khi sửa, chạy lại kiểm tra coverage trên log thật là việc của người dùng/Claude, không phải của bạn.
