#!/usr/bin/env bash
# Sao lưu database của lab (chỉ ĐỌC, không sửa gì trên cluster) để có thể dựng lại hệ thống ở máy khác.
#
#   ctx-openstack  crapi/postgresdb-0         -> postgres-crapi.sql.gz      (user, xe, report)
#   ctx-openstack  identity/keycloak-db       -> postgres-keycloak.sql.gz   (realm, user, client)
#   ctx-aws        crapi/mongodb-0            -> mongodb-crapi.archive.gz   (community)
#   WITH_SECRETS=1 thêm: Secret của các namespace crapi/identity/vault/plg-stack (2 cluster) + dữ liệu Vault (/vault/data)
#                  + WireGuard /etc/wireguard trên os_gateway và aws_gateway (qua SSH; đổi host bằng WG_HOSTS="tên=user@ip ...")
#                  + Device CA (deploy/vendor/device-ca) + SPIRE root CA (spire/root-ca) trên VM này
#                  -> NHẠY CẢM: khóa ký JWT, mật khẩu DB, unseal key, private key WireGuard/CA. Chỉ lưu trên máy của bạn,
#                     KHÔNG đưa lên git.
#
# Cách dùng
#   Ghi ra thư mục trên VM:  bash scripts/backup_db_v8.sh /đường/dẫn/thư-mục
#   Tải thẳng về laptop (không tốn ổ đĩa VM; file tạm nằm trong RAM /dev/shm):
#     gcloud compute ssh ztlab-gcp --zone us-central1-a -- \
#       "bash ~/KLTN/Zero-Trust-based-Security-Detection-and-Response/scripts/backup_db_v8.sh -" > kltn-db-backup.tar.gz
#     (thêm WITH_SECRETS=1 trước 'bash' để kèm Secret + Vault)
#
# Ghi chú cho dataset v8: Postgres đang log mọi câu lệnh và Mongo đang profile mọi thao tác, nên lần dump này để lại
# vài dòng log. Mọi kết nối dùng application name 'kltn-backup'; thời điểm bắt đầu/kết thúc ghi trong MANIFEST.txt
# để loại các dòng đó khỏi phân tích.
set -euo pipefail

DEST="${1:-}"
[ -n "$DEST" ] || { echo "dùng: $0 <thư-mục> | -   (xem đầu file)" >&2; exit 2; }
WITH_SECRETS="${WITH_SECRETS:-0}"
K="kubectl --request-timeout=60s"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
log() { echo "[backup $(date -u +%H:%M:%S)] $*" >&2; }

if [ "$DEST" = "-" ]; then
  WORK="$(mktemp -d /dev/shm/kltn-db-backup.XXXXXX)"
  trap 'rm -rf "$WORK"' EXIT
else
  mkdir -p "$DEST"; WORK="$DEST"
fi
OUT="$WORK/kltn-db-backup-$STAMP"
mkdir -p "$OUT"
umask 077

T0="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

log "crAPI Postgres (ctx-openstack)"
$K --context ctx-openstack -n crapi exec postgresdb-0 -- \
  sh -c 'PGAPPNAME=kltn-backup pg_dumpall -U "$POSTGRES_USER" | gzip -c' > "$OUT/postgres-crapi.sql.gz"

log "Keycloak Postgres (ctx-openstack)"
$K --context ctx-openstack -n identity exec deploy/keycloak-db -- \
  sh -c 'PGAPPNAME=kltn-backup pg_dumpall -U "$POSTGRES_USER" | gzip -c' > "$OUT/postgres-keycloak.sql.gz"

log "crAPI MongoDB (ctx-aws)"
$K --context ctx-aws -n crapi exec mongodb-0 -- \
  sh -c 'mongodump --quiet --archive --gzip --uri "mongodb://$MONGO_INITDB_ROOT_USERNAME:$MONGO_INITDB_ROOT_PASSWORD@localhost:27017/?authSource=admin&appName=kltn-backup"' \
  > "$OUT/mongodb-crapi.archive.gz"

if [ "$WITH_SECRETS" = "1" ]; then
  mkdir -p "$OUT/secrets"
  for ctx in ctx-aws ctx-openstack; do
    for ns in crapi identity vault plg-stack; do
      if $K --context "$ctx" get ns "$ns" >/dev/null 2>&1; then
        log "Secret $ctx/$ns"
        $K --context "$ctx" -n "$ns" get secret -o yaml > "$OUT/secrets/$ctx-$ns.yaml"
      fi
    done
  done
  log "Vault data (ctx-aws vault/vault-0:/vault/data)"
  $K --context ctx-aws -n vault exec vault-0 -- tar -C /vault -czf - data > "$OUT/secrets/vault-data.tar.gz"

  # WireGuard: /etc/wireguard (wg0.conf, privatekey, publickey) trên 2 gateway, đọc qua SSH (sudo tar, không sửa gì)
  SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
  for pair in ${WG_HOSTS:-os_gateway=ubuntu@172.10.10.120 aws_gateway=ubuntu@52.62.78.40}; do
    name="${pair%%=*}"; target="${pair#*=}"
    log "WireGuard $name ($target)"
    ssh "${SSH_OPTS[@]}" "$target" 'sudo tar -C /etc -czf - wireguard' > "$OUT/secrets/wireguard-$name.tar.gz"
    ssh "${SSH_OPTS[@]}" "$target" 'sudo wg show wg0' > "$OUT/secrets/wireguard-$name-status.txt" 2>/dev/null || true
  done

  # CA cục bộ trên VM này (đã .gitignore): Device CA (mTLS thiết bị + cert edge + cert đã cấp) và SPIRE root CA
  REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  log "Device CA ($REPO/deploy/vendor/device-ca)"
  tar -C "$REPO/deploy/vendor" -czf "$OUT/secrets/device-ca.tar.gz" device-ca
  log "SPIRE root CA ($REPO/spire/root-ca)"
  tar -C "$REPO/spire" -czf "$OUT/secrets/spire-root-ca.tar.gz" root-ca
fi

T1="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# kiểm tra nhanh: file gzip đọc được và không rỗng
for f in $(find "$OUT" -name '*.gz'); do
  gzip -t "$f" || { log "LỖI: $f hỏng"; exit 1; }
  [ "$(gzip -dc "$f" | head -c 1 | wc -c)" = "1" ] || { log "LỖI: $f rỗng"; exit 1; }
done

{
  echo "kltn-db-backup $STAMP"
  echo "started_utc=$T0"
  echo "finished_utc=$T1"
  echo "application_name=kltn-backup  (lọc các dòng log Postgres/Mongo này khỏi dataset v8)"
  echo "with_secrets=$WITH_SECRETS"
  for c in ctx-aws ctx-openstack; do
    echo "--- images $c"
    $K --context "$c" get pods -A -o jsonpath='{range .items[*]}{.metadata.namespace}/{.metadata.name} {range .spec.containers[*]}{.image} {end}{"\n"}{end}' 2>/dev/null \
      | grep -E '^(crapi|identity|vault)/' || true
  done
  echo "--- sha256"
  (cd "$OUT" && find . -type f ! -name MANIFEST.txt -print0 | sort -z | xargs -0 sha256sum)
} > "$OUT/MANIFEST.txt"

log "xong: $(du -sh "$OUT" | cut -f1) ($T0 -> $T1)"
if [ "$DEST" = "-" ]; then
  tar -C "$WORK" -czf - "$(basename "$OUT")"
else
  log "đã ghi vào $OUT"
fi
