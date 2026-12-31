# M3: phân loại 103 chỗ gitleaks báo (lịch sử git, nhánh fix/zt-enforcement, 24/12)
Phân loại theo hình dạng giá trị, không in giá trị.

| Loại | Số chỗ | Nhận xét |
|---|---|---|
| Chuỗi hex 64 ký tự trong `docs/FREEZE-*.runtime.json` và `v8/rebuild-20261124/runtime-now.json` | 85 | Mã băm SHA-256 của ảnh và cấu hình, báo nhầm |
| `Authorization: Bearer` và JWT trong tài liệu đồ án cũ (`HUONG_DAN.md`, `DEMO_FLOW_CHITIET.md`, `tests/scenario_20_replay_attack.sh`) | 11 | Biến shell, chỗ trống hoặc token mẫu ngắn. Riêng 2 JWT dài 263 ký tự trong `scenario_20` thuộc hệ thống cũ (6/2026), tệp không còn trong kho |
| `curl -u` | 3 | 1 là biến; 2 là tài khoản mẫu của tài liệu cũ, tệp không còn trong kho |
| `key_pair_id` trong `terraform.tfstate` (4/2026) | 3 | Mã định danh, không phải khoá. Tệp không còn trong kho |
| Chuỗi ngắn trong `BAOCAO-SUA-GANNHAN-C1.md` | 1 | Đoạn văn mô tả cấu hình Keycloak |

# Tệp gitleaks không báo nhưng cần nêu
| Tệp trong kho | Kiểm tra | Kết quả |
|---|---|---|
| `k8s/keycloak/secret.yaml` | So mã băm với Secret `identity/keycloak-secret` đang chạy | Hai mật khẩu đều KHÁC giá trị đang dùng |
| `deploy/vendor/crapi-keys/jwks.json` | Có khoá riêng RSA; so với Secret trên cụm | **Đang được dùng** ở Secret `crapi/crapi-jwt-key` của cả hai cụm. Đây là khoá đi kèm crAPI, nên ai đọc được kho mã đều ký được JWT nội bộ của crAPI. Hạn chế còn lại |
| `deploy/backups/vault/vault-20260918T182744Z.tar.gz` | Liệt kê tên tệp | 76 mục, dữ liệu lưu trữ của Vault (Vault mã hoá lớp lưu trữ). Đã dò toàn bộ lịch sử git: không có khoá mở niêm phong hay root token đang dùng. Nên bỏ khỏi kho |
| `v6/backup-os-20261118T115512Z/jwks.json` | Không có thành phần `d` | Chỉ có khoá công khai |
| `device-ca.key` | `git log --all`, `.gitignore` | Chưa từng vào git, nằm trong thư mục bị bỏ qua |
