#!/usr/bin/env bash
# Khôi phục lab KLTN trên MÁY MỚI từ GitHub (repo code + repo private kltn-data). Xem docs/KHOI-PHUC-MAY-MOI.md.
#
#   bash scripts/restore_from_backup.sh files        # TRƯỚC deploy: lấy backup, khôi phục .env, terraform state,
#                                                    #   CA, inventory, ~/.ssh, ~/.kube, (tùy chọn) /etc/kolla, results/
#   bash scripts/restore_from_backup.sh wireguard    # SAU deploy: chép /etc/wireguard cũ lên os_gateway mới
#   bash scripts/restore_from_backup.sh databases    # SAU deploy: nạp lại DB Keycloak + crAPI (ghi đè DB mới tạo)
#
# Biến môi trường: DATA_REPO (mặc định https://github.com/verstecktH0311/kltn-data.git), BACKUP_DIR (mặc định ~/kltn-backup),
#                  RESTORE_KOLLA=1 để chép /etc/kolla cũ (giữ mật khẩu OpenStack cũ; chạy TRƯỚC kolla deploy),
#                  OS_GATEWAY (mặc định ubuntu@172.10.10.120, lấy từ inventory sau terraform openstack).
# CHƯA chạy thử trên máy mới (không thể thử trên lab đang thu dữ liệu). Các bước ghi đè đều hỏi xác nhận.
set -euo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA_REPO="${DATA_REPO:-https://github.com/verstecktH0311/kltn-data.git}"
B="${BACKUP_DIR:-$HOME/kltn-backup}"
log() { echo "[restore $(date +%H:%M:%S)] $*" >&2; }
ask() { read -r -p "$1 [y/N] " a; [ "$a" = y ] || [ "$a" = Y ]; }
K="kubectl --request-timeout=120s"

fetch_backup() {
  mkdir -p "$B"
  if [ ! -f "$B/secrets/kltn-db.tar.gz" ]; then
    log "tải nhánh backup-lab-secrets (cần quyền vào repo private)"
    git clone -q --depth 1 --branch backup-lab-secrets "$DATA_REPO" "$B/secrets"
  fi
  if [ ! -d "$B/db" ]; then mkdir -p "$B/db" && tar -C "$B/db" --strip-components=1 -xzf "$B/secrets/kltn-db.tar.gz"; fi
}

case "${1:-}" in
files)
  fetch_backup
  log "khôi phục file không có trên git (.env, terraform state, CA, inventory...) vào $REPO"
  tar -C "$(dirname "$REPO")" -xzf "$B/secrets/kltn-repo.tar.gz" \
      --transform "s#^Zero-Trust-based-Security-Detection-and-Response#$(basename "$REPO")#" --skip-old-files
  log "  (--skip-old-files: file đã có trong bản clone được giữ nguyên, chỉ thêm file thiếu)"
  mkdir -p "$B/home" && tar -C "$B/home" -xzf "$B/secrets/kltn-home.tar.gz"
  if [ -d "$HOME/.ssh" ] && ls "$HOME/.ssh" | grep -q .; then
    ask "~/.ssh đã có file. Chép thêm key cũ (không ghi đè file trùng tên)?" && cp -rn "$B/home/.ssh/." "$HOME/.ssh/"
  else
    mkdir -p "$HOME/.ssh" && cp -r "$B/home/.ssh/." "$HOME/.ssh/"
  fi
  chmod 700 "$HOME/.ssh"; chmod 600 "$HOME"/.ssh/* 2>/dev/null || true; chmod 644 "$HOME"/.ssh/*.pub 2>/dev/null || true
  mkdir -p "$HOME/.kube"; [ -f "$HOME/.kube/config" ] || cp "$B/home/.kube/config" "$HOME/.kube/config"
  log "báo cáo .docx/.pdf cũ nằm ở $B/home"
  if [ "${RESTORE_KOLLA:-0}" = 1 ]; then
    ask "Chép /etc/kolla cũ (mật khẩu OpenStack cũ) — chỉ làm TRƯỚC khi kolla deploy?" && sudo cp -rn "$B/home/etc/kolla" /etc/
  fi
  log "tải results/ (2 nhánh results-part-*, khoảng 2,4 GB)"
  for br in results-part-01 results-part-02; do
    d="$B/$br"; [ -d "$d" ] || git clone -q --depth 1 --branch "$br" "$DATA_REPO" "$d"
    mkdir -p "$REPO/results"; cp -rn "$d/." "$REPO/results/"; rm -rf "$REPO/results/.git"
  done
  log "xong bước files. Tiếp theo: bash scripts/deploy-all.sh (KHÔNG apply/destroy terraform/aws)"
  ;;
wireguard)
  fetch_backup
  T="${OS_GATEWAY:-ubuntu@172.10.10.120}"
  tar -C "$B/db/secrets" -xzf "$B/db/secrets/wireguard-os_gateway.tar.gz" 2>/dev/null || true
  log "chép /etc/wireguard cũ lên $T (giữ khóa cũ để gateway AWS nhận đúng peer)"
  ask "Ghi đè /etc/wireguard trên $T và khởi động lại wg0?" || exit 0
  tar -C "$B/db/secrets" -czf - wireguard | ssh "$T" 'sudo tar -C /etc -xzf - && sudo chmod 600 /etc/wireguard/* && sudo systemctl restart wg-quick@wg0 && sudo wg show wg0'
  ;;
databases)
  fetch_backup
  ask "Ghi đè DB Keycloak (identity/keycloak-db) và crAPI (crapi/postgresdb-0) trên ctx-openstack bằng bản sao lưu?" || exit 0
  log "Keycloak: dừng keycloak, nạp lại DB (giữ realm, user victim01-12, KHÓA KÝ JWT cũ)"
  $K --context ctx-openstack -n identity scale deploy/keycloak --replicas=0
  $K --context ctx-openstack -n identity exec deploy/keycloak-db -- sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "DROP DATABASE IF EXISTS keycloak WITH (FORCE)"'
  zcat "$B/db/postgres-keycloak.sql.gz" | $K --context ctx-openstack -n identity exec -i deploy/keycloak-db -- sh -c 'psql -q -U "$POSTGRES_USER" -d postgres' >/dev/null
  $K --context ctx-openstack -n identity scale deploy/keycloak --replicas=1
  log "crAPI: dừng các dịch vụ dùng Postgres, nạp lại DB (giữ ID user/xe/report -> fixtures cũ còn đúng)"
  deps=$($K --context ctx-openstack -n crapi get deploy -o name | grep -E 'identity|workshop' || true)
  for d in $deps; do $K --context ctx-openstack -n crapi scale "$d" --replicas=0; done
  $K --context ctx-openstack -n crapi exec postgresdb-0 -- sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "DROP DATABASE IF EXISTS crapi WITH (FORCE)"'
  zcat "$B/db/postgres-crapi.sql.gz" | $K --context ctx-openstack -n crapi exec -i postgresdb-0 -- sh -c 'psql -q -U "$POSTGRES_USER" -d postgres' >/dev/null
  for d in $deps; do $K --context ctx-openstack -n crapi scale "$d" --replicas=1; done
  log "xong. Kiểm tra: đăng nhập victim01, gọi /identity/api/v2/vehicle/vehicles phải ra đúng vehicle_id trong results/campaign-v8-*/adapter/fixtures-offline.json"
  log "(ghi chú: psql báo 'role ... already exists' khi nạp là bình thường)"
  ;;
*) sed -n 2,15p "$0"; exit 2 ;;
esac
