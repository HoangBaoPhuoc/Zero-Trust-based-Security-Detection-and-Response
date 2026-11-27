#!/usr/bin/env bash
# Xuất TOÀN BỘ dữ liệu cần giữ của VM lab ra stdout (tar), để kéo thẳng về máy cá nhân.
# Không ghi file nào lên ổ đĩa VM (file tạm, nếu có, nằm trong RAM /dev/shm). Chỉ ĐỌC.
#
#   repo     repo KLTN trừ results/ và thứ tải lại được (.terraform, .istio-*, venv, __pycache__);
#            GỒM cả file .gitignore: Device CA, SPIRE root CA, .env*, terraform state   -> tar.gz, khoảng 60 MB
#   db       database + Secret + Vault + WireGuard + CA (scripts/backup_db_v8.sh, WITH_SECRETS=1)  -> tar.gz, khoảng 7 MB
#   home     báo cáo .docx/.pdf/.md, log deploy trong ~, ~/.ssh, ~/.kube/config, /etc/kolla (sudo),
#            danh sách package của các venv                                           -> tar.gz, vài MB
#   results  results/ (dataset các campaign, kết quả pilot)                           -> tar (không nén lại), khoảng 2,4 GB
#
# Chạy trên MÁY CÁ NHÂN (bash: Linux, macOS, WSL, Git Bash):
#   for p in repo db home; do
#     gcloud compute ssh ztlab-gcp --zone us-central1-a -- \
#       "bash ~/KLTN/Zero-Trust-based-Security-Detection-and-Response/scripts/export_all_v8.sh $p" > kltn-$p.tar.gz
#   done
#   gcloud compute ssh ztlab-gcp --zone us-central1-a -- \
#     "bash ~/KLTN/Zero-Trust-based-Security-Detection-and-Response/scripts/export_all_v8.sh results" > kltn-results.tar
#
# repo/db/home chứa khóa bí mật (private key, mật khẩu, token): chỉ giữ trên máy cá nhân, không đưa lên git/chat.
set -euo pipefail

PART="${1:-}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
log() { echo "[export $(date -u +%H:%M:%S)] $*" >&2; }

case "$PART" in
  repo)
    log "repo (trừ results, .terraform, .istio-*, venv, __pycache__)"
    tar -C "$(dirname "$REPO")" -czf - \
      --exclude="$(basename "$REPO")/results" \
      --exclude='.terraform' --exclude='.istio-*' --exclude='.venv' --exclude='__pycache__' --exclude='*.pyc' \
      --exclude='.pytest_cache' \
      "$(basename "$REPO")"
    ;;
  db)
    WITH_SECRETS=1 bash "$REPO/scripts/backup_db_v8.sh" -
    ;;
  home)
    TMP="$(mktemp -d /dev/shm/kltn-export.XXXXXX)"; trap 'rm -rf "$TMP"' EXIT
    mkdir -p "$TMP/venv-packages"
    for v in ml-venv ztlab-venv kolla-venv; do
      [ -x "$HOME/$v/bin/pip" ] && "$HOME/$v/bin/pip" freeze > "$TMP/venv-packages/$v.txt" 2>/dev/null || true
    done
    files=()
    for f in "$HOME"/*.docx "$HOME"/*.pdf "$HOME"/*.md "$HOME"/*.log; do [ -e "$f" ] && files+=("${f#$HOME/}"); done
    for f in .ssh .kube/config .ansible.cfg; do [ -e "$HOME/$f" ] && files+=("$f"); done
    log "home: ${#files[@]} mục + danh sách package venv"
    if sudo -n true 2>/dev/null && [ -d /etc/kolla ]; then
      log "kèm /etc/kolla (cấu hình + passwords.yml của OpenStack)"
      sudo -n tar -czf - -C "$HOME" "${files[@]}" -C "$TMP" venv-packages -C / etc/kolla
    else
      log "không có sudo hoặc /etc/kolla: bỏ qua /etc/kolla"
      tar -czf - -C "$HOME" "${files[@]}" -C "$TMP" venv-packages
    fi
    ;;
  results)
    log "results ($(du -sh "$REPO/results" | cut -f1)); campaign đang chạy thì thư mục v8 vẫn còn được ghi tiếp"
    tar -C "$REPO" -cf - results
    ;;
  *)
    echo "dùng: $0 repo|db|home|results   (xem đầu file)" >&2; exit 2 ;;
esac
log "xong phần $PART"
