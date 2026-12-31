#!/usr/bin/env bash
# usage: pack.sh <zip name> <path>...   (relative to eval-results) secret scan, then zip + sha256; refuses on any finding
set -euo pipefail; cd "$(dirname "$0")/.."; Z="$1"; shift; S=$(mktemp -d /dev/shm/ev-pack.XXXX); trap 'rm -rf "$S"' EXIT
for p in "$@"; do mkdir -p "$S/eval-results/$(dirname "$p")"; cp -rL "$p" "$S/eval-results/$(dirname "$p")/"; done
find "$S" -name __pycache__ -prune -exec rm -rf {} +
L='Test1''234!'; { grep -rlF "$L" "$S" 2>/dev/null || true; } | xargs -r sed -i "s/$L/<LAB_PASSWORD>/g"   # staging copy only
python3 - "$S" <<'P'
import sys,re,pathlib,gzip
pat={'jwt co chu ky':rb'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{40,}','khoa rieng':rb'-----BEGIN [A-Z ]*PRIVATE KEY','aws key':rb'AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}','github':rb'gh[pousr]_[A-Za-z0-9]{30,}','vault token':rb'hv[sb]\.[A-Za-z0-9_-]{20,}','refresh/cookie':rb'ztlab_bff_session=(?!REDACTED|\*|<|\[|[A-Za-z0-9_-]+\.REDACTED)[A-Za-z0-9._-]{20,}','ma tai khoan':rb'2903'+rb'30817921','mat khau':rb'ztlab-admin-'+rb'2026|ZTALab'+rb'2026!|Test1'+rb'234!'}
bad=0
for f in pathlib.Path(sys.argv[1]).rglob('*'):
    if not f.is_file(): continue
    b=f.read_bytes(); b=gzip.decompress(b) if f.suffix=='.gz' else b
    for n,p in pat.items():
        m=re.findall(p,b)
        if m: bad+=1; print('CHAN',n,len(m),f.relative_to(sys.argv[1]))
sys.exit(1 if bad else 0)
P
export PATH="$HOME/eval-tools:$PATH"; command -v gitleaks >/dev/null && { gitleaks dir "$S" -c scripts/gitleaks-pack.toml --no-banner --redact -l error || { echo 'gitleaks bao co phat hien'; gitleaks dir "$S" -c scripts/gitleaks-pack.toml --no-banner --redact -v 2>/dev/null | grep -E '^(File|RuleID|Line)' | head -20; exit 1; }; }
(cd "$S" && python3 -m zipfile -c "$OLDPWD/$Z" eval-results/); ls -la "$Z" | awk '{print $5,$9}'; sha256sum "$Z" | tee "$Z.sha256"
