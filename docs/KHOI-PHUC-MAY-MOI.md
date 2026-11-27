# Khôi phục lab trên máy mới

Ngày soạn 27/11/2026. Dùng khi VM GCP `ztlab-gcp` đã tắt (hết credit) và cần dựng lại nửa OpenStack để thu tiếp dữ liệu.

**Ý chính:** AWS vẫn chạy nguyên. Chỉ dựng lại nửa OpenStack, rồi khôi phục **đúng khóa và database cũ** để phía AWS không nhận ra đã đổi máy.

## Dữ liệu nằm ở đâu

| Thứ | Repo GitHub | Nhánh |
|---|---|---|
| Code, tài liệu, script | `HoangBaoPhuoc/Zero-Trust-based-Security-Detection-and-Response` (public) | `feat/phase-c-freeze-gate2` |
| Dataset `results/` | `verstecktH0311/kltn-data` (**private**) | `results-part-01`, `results-part-02` |
| Database, Secret, Vault, WireGuard, CA, `.env`, terraform state, `~/.ssh`, `/etc/kolla`, báo cáo | `verstecktH0311/kltn-data` (**private**) | `backup-lab-secrets` |

Không mang theo được: volume Docker của OpenStack (ổ đĩa các VM bên trong). Phần này dựng lại bằng script, sau đó nạp lại database.

## Yêu cầu máy mới

- Ubuntu 22.04, tối thiểu 8 vCPU, 32 GB RAM, 150 GB đĩa trở lên (lab cũ dùng khoảng 22 GB RAM).
- **Bắt buộc có `/dev/kvm`** (ảo hóa lồng nhau). Trên GCP phải tạo VM với `--enable-nested-virtualization`.
- Đồng hồ hệ thống đúng UTC (xem sự cố đồng hồ trong `scripts/openstack-aio-preflight.sh`).
- Git đăng nhập được repo private `kltn-data` (token hoặc SSH key).

## Các bước

1. **Clone code**
   ```bash
   git clone -b feat/phase-c-freeze-gate2 https://github.com/HoangBaoPhuoc/Zero-Trust-based-Security-Detection-and-Response.git
   cd Zero-Trust-based-Security-Detection-and-Response
   ```
2. **Khôi phục file không có trên git và dataset**
   ```bash
   bash scripts/restore_from_backup.sh files
   ```
   Lệnh này khôi phục `.env`, terraform state, `spire/root-ca`, `deploy/vendor/device-ca`, inventory, `~/.ssh`, `~/.kube/config` và `results/` (khoảng 2,4 GB). Muốn giữ mật khẩu OpenStack cũ thì thêm `RESTORE_KOLLA=1` trước lệnh, và phải làm trước khi cài Kolla.
3. **Dựng hạ tầng và ứng dụng**
   ```bash
   bash scripts/deploy-all.sh
   ```
   Xem chi tiết ở `baocao-hatang/DEPLOY.md`. **Không chạy `terraform apply` hay `destroy` trong `terraform/aws`**, để tránh đụng vào AWS đang chạy. Nếu script đòi bước AWS thì dùng `--from-step` để bỏ qua. SPIRE và Device CA sẽ dùng lại CA cũ đã khôi phục ở bước 2, nên vẫn khớp với AWS.
4. **WireGuard:** giữ khóa cũ để gateway AWS nhận đúng peer.
   ```bash
   OS_GATEWAY=ubuntu@<floating-ip-mới-của-os-gateway> bash scripts/restore_from_backup.sh wireguard
   ```
5. **Database:** giữ user victim01–12, khóa ký JWT của Keycloak, và ID xe hay report của crAPI.
   ```bash
   bash scripts/restore_from_backup.sh databases
   ```
6. **Kiểm tra trước khi thu dữ liệu**
   - Lần lượt chạy: `kubectl --context ctx-aws get nodes` và `kubectl --context ctx-openstack get nodes`, rồi `sudo wg show` trên os_gateway (phải có handshake gần đây).
   - Đăng nhập victim01: `vehicle_id` phải trùng với `results/campaign-v8-20261124T1132Z/adapter/fixtures-offline.json`.
   - OPA bên AWS phải chấp nhận token mới của Keycloak (khóa ký cũ đã được khôi phục).
   - Chạy campaign ở chế độ thử (`DRY_RUN=1 scripts/launch_campaign_v8.sh`) phải qua hết bước kiểm tra trước khi chạy (preflight).

## Thu phần còn thiếu

1. **Export chunk dở dang trước tiên.** Loki ở AWS giữ log 30 ngày, nên chunk chưa kịp export khi VM cũ tắt vẫn lấy được.
2. **Chạy nền khởi động 12–24 giờ** trước khi chạy tấn công. Các đặc trưng lịch sử (cặp user–object mới, baseline của từng user) cần ổn định lại.
3. **Lập plan mới chỉ gồm các unit chưa chạy.** Xem `results/campaign-v8-20261124T1132Z/adapter/episodes.jsonl`: unit nào chưa có `status: verified` thì đưa vào plan mới. Dùng lại code đã freeze, tạo một freeze mới cho đợt này.
4. **Nên chạy cùng v8b** (`docs/CAMPAIGN-V8B-PLAN-DRAFT.md`): thêm benign hợp lệ truy cập nhiều object (H1–H4). Lab đằng nào cũng phải thu lại, nên làm luôn để sửa điểm yếu "dữ liệu quá sạch".
5. **Ghi dữ liệu vào thư mục mới** và ghi trong khóa luận đây là **môi trường 2**. Khi phân tích, so phân phối benign giữa hai đoạn trước khi gộp.

## Lưu ý

- Script `restore_from_backup.sh` **chưa được chạy thử trên máy mới**: không thể thử ghi đè trên lab đang thu dữ liệu. Các bước ghi đè đều hỏi xác nhận trước.
- Các dòng log `kltn-backup` trong dataset v8, lúc 27/11 08:49, 08:51 và khoảng 09:05 UTC, là do lần sao lưu database sinh ra. Cần loại chúng khi phân tích.
- Giữ repo `kltn-data` ở chế độ **private**: nhánh `backup-lab-secrets` chứa toàn bộ khóa của lab.
