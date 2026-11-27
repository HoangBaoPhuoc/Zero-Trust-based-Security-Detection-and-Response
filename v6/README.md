# v6 — quyền sở hữu object nằm trong PDP (OPA)

**Mục đích.** Ở v5, BFF tự gắn `x-object-authz` rồi OPA chỉ ghi lại. Ở v6, **PDP tự quyết định** "object này của ai":
so danh tính người gọi (JWT Keycloak đã xác thực chữ ký) với dữ liệu sở hữu mà PDP nắm, rồi ghi `object_verdict`
(`owner` / `foreign` / `unknown`) vào kết quả quyết định. Chế độ **shadow**: `allow` không đổi, không chặn gì.

**Không sửa file v5.** Mọi thứ ở đây là file mới; `opa/crapi-policies/*`, `services/bff/*` và cụm đang chạy (v5) giữ nguyên.

| File | Vai trò |
|---|---|
| `opa/object_authz_v6.rego` | Thêm quy tắc vào package `zta.crapi.authz`: `object_ref`, `object_caller`, `object_verdict`, `decision` |
| `opa/object_authz_v6_test.rego` | 13 test Rego (đã chạy đạt 13/13 cùng chính sách v5) |
| `bff/owners_sync.py` | Đọc grant của BFF trong Redis, xuất `data.zta_owners` |
| `../ml/object_authz_features_v6.py` | Đọc `object_verdict` từ decision log, ra 6 cột `oa_*` như v5 |
| `../ml/reexport_identity_v6.py` | Xuất lại log: giữ tên người dùng, bỏ token, đưa `result` object về boolean cho các bộ đọc cũ |
| `../ml/assemble_v5.py --object-source v6` | Ghép bảng đặc trưng với nguồn v6 |

## Triển khai (CHƯA làm, chưa thử trên cụm)
1. **Dữ liệu sở hữu.** Chạy `owners_sync.py` theo lịch (mẫu giống `opa-jwks-cronjob.yaml`): ghi ConfigMap, mount vào OPA ở một thư mục mới, thêm thư mục đó vào `--watch`. OPA chạy **3 replica** và Istio chỉ cho `GET /health` vào cổng 8181, nên **không đẩy dữ liệu trực tiếp qua REST**.
2. **Chính sách.** Thêm `object_authz_v6.rego` vào ConfigMap `opa-policies-crapi`.
3. **Đường ext_authz.** Đổi `path` trong `opa-config` của cụm AWS từ `zta/crapi/authz/allow` sang `zta/crapi/authz/decision`
   (kết quả là object có khóa `allowed`). Cần kiểm tra trên cụm thật rằng plugin Envoy của OPA nhận object này và decision log ghi cả `result`.
4. **Bỏ header của BFF (tùy chọn).** Parser v6 chỉ đọc kết quả của PDP và bỏ qua mọi header, nên không bắt buộc.

## Hạn chế và việc chưa kiểm chứng
- **Nhất quán muộn.** Grant tới PDP sau lần đồng bộ kế tiếp cộng thời gian ConfigMap lan truyền; request trước đó là `unknown`, không bao giờ `foreign`.
  Đây là tình huống bằng chứng chưa đủ có thật, không phải mô phỏng.
- **Phạm vi.** Chỉ request đọc vehicle location và mechanic report, như v5.
- **Nguồn sự thật vẫn là BFF** (học grant từ phản hồi của chính chủ). v6 chuyển nơi **quyết định**, không chuyển nơi **học** quyền sở hữu.
- **Chưa chạy end-to-end.** Đã kiểm thử: Rego (13), parser và đồng bộ (10). Chưa triển khai lên cụm, chưa kiểm tra latency của PDP, chưa thu dữ liệu v6.
- Dung lượng ConfigMap tối đa khoảng 1 MiB; với 12 người dùng thì dư, nhưng cần xem lại nếu mở rộng.
