#!/usr/bin/env bash
# Device CA nằm trong Vault PKI (mount device_pki): Vault ký, khoá riêng của CA không rời Vault và không cần có trên đĩa.
#
#   scripts/device-ca-vault.sh import          nạp CA hiện có (giữ nguyên CA nên mọi chứng chỉ đã cấp vẫn dùng được)
#   scripts/device-ca-vault.sh ready           exit 0 nếu mount đã có CA
#   scripts/device-ca-vault.sh sign <device-id> <compliant|non-compliant> <ttl-days> <csr-file>   in chứng chỉ ra stdout
#
# Khoá riêng của THIẾT BỊ sinh tại máy gọi, chỉ gửi CSR đi. Posture do role của Vault quyết định, không lấy từ CSR.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CA_DIR="${DEVICE_CA_DIR:-$REPO_ROOT/deploy/vendor/device-ca}"
AWS_CONTEXT="${AWS_CONTEXT:-ctx-aws}"

# Token đi qua stdin, không nằm trong tham số dòng lệnh. Phần còn lại của stdin dành cho lệnh vault (vd. pem_bundle=-).
v() {
  local token
  token="$(kubectl --context "$AWS_CONTEXT" -n vault get secret vault-unseal-keys -o jsonpath='{.data.root-token}' | base64 -d)"
  { printf '%s\n' "$token"; cat; } | kubectl --context "$AWS_CONTEXT" -n vault exec -i vault-0 -- \
    sh -c 'read -r VAULT_TOKEN; export VAULT_TOKEN BAO_TOKEN="$VAULT_TOKEN" VAULT_ADDR=http://127.0.0.1:8200; exec vault "$@"' sh "$@"
}

case "${1:-}" in
  ready)
    v read -field=certificate device_pki/cert/ca </dev/null 2>/dev/null | grep -q 'BEGIN CERTIFICATE' ;;
  import)
    [[ -s "$CA_DIR/device-ca.key" && -s "$CA_DIR/device-ca.crt" ]] || { echo "Thiếu $CA_DIR/device-ca.{key,crt}" >&2; exit 1; }
    if ! "$0" ready; then
      v secrets enable -path=device_pki pki </dev/null >/dev/null 2>&1 || true
      v secrets tune -max-lease-ttl=87600h device_pki </dev/null >/dev/null
      cat "$CA_DIR/device-ca.key" "$CA_DIR/device-ca.crt" | v write device_pki/config/ca pem_bundle=- >/dev/null
    fi
    for posture in compliant non-compliant; do
      v write "device_pki/roles/device-$posture" allow_any_name=true enforce_hostnames=false allow_ip_sans=false \
        allowed_uri_sans="spiffe://ztlab.local/device/*" use_csr_sans=false use_csr_common_name=false \
        key_type=ec key_bits=256 client_flag=true server_flag=false key_usage=DigitalSignature \
        country=VN organization=ZT-Lab ou="posture:$posture" ttl=168h max_ttl=720h </dev/null >/dev/null
    done
    a="$(v read -field=certificate device_pki/cert/ca </dev/null | openssl x509 -noout -fingerprint -sha256)"
    b="$(openssl x509 -in "$CA_DIR/device-ca.crt" -noout -fingerprint -sha256)"
    [[ "$a" == "$b" ]] || { echo "CA trong Vault KHÁC CA trên đĩa, dừng" >&2; exit 1; }
    echo "[ OK ] Vault giữ đúng Device CA đang dùng: $b" ;;
  sign)
    [[ $# -eq 5 && "$2" =~ ^[A-Za-z0-9_-]+$ && "$3" =~ ^(compliant|non-compliant)$ && "$4" =~ ^[0-9]+$ ]] || { echo "Tham số sai" >&2; exit 1; }
    v write -field=certificate "device_pki/sign/device-$3" csr=- common_name="$2" exclude_cn_from_sans=true \
      uri_sans="spiffe://ztlab.local/device/$2" ttl="$(( $4 * 24 ))h" < "$5" ;;
  *) sed -n '2,8p' "$0" >&2; exit 1 ;;
esac
