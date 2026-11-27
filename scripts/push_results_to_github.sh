#!/usr/bin/env bash
# Đẩy results/ lên một repo GitHub PRIVATE, theo từng đợt < 1,5 GB (mỗi đợt là một nhánh orphan riêng),
# git-dir đặt trong RAM (/dev/shm) nên không tốn ổ đĩa VM. Không sửa gì trong results/.
#
#   bash scripts/push_results_to_github.sh <owner>/<repo>          # vd verstecktH0311/kltn-data
#   DRY_RUN=1 bash scripts/push_results_to_github.sh <owner>/<repo> # chỉ in các đợt
#
# Cần: ~/.gh-cred-tmp do chủ repo tự tạo (dòng https://<user>:<token>@github.com). Script xóa file này khi xong.
# Repo PHẢI private: results/ có log cũ chứa access token Keycloak.
set -euo pipefail
REPO_SLUG="${1:?dùng: $0 <owner>/<repo>}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/results"
CRED="$HOME/.gh-cred-tmp"
LIMIT=$((1500 * 1024 * 1024))
log() { echo "[push $(date -u +%H:%M:%S)] $*" >&2; }

# chia các thư mục con cấp 1 của results/ thành các đợt <= LIMIT
mapfile -t ITEMS < <(cd "$ROOT" && du -sb -- * | sort -k2)
batches=(); cur=""; size=0
for line in "${ITEMS[@]}"; do
  s="${line%%$'\t'*}"; d="${line#*$'\t'}"
  if [ -n "$cur" ] && [ $((size + s)) -gt $LIMIT ]; then batches+=("$cur"); cur=""; size=0; fi
  cur="$cur $d"; size=$((size + s))
done
[ -n "$cur" ] && batches+=("$cur")
for i in "${!batches[@]}"; do
  log "đợt $((i+1)): $(cd "$ROOT" && du -csh ${batches[$i]} | tail -1 | cut -f1) —$(echo ${batches[$i]} | wc -w) thư mục"
done
[ "${DRY_RUN:-0}" = "1" ] && exit 0

[ -f "$CRED" ] || { log "chưa có $CRED"; exit 1; }
trap '[ "${KEEP_CRED:-0}" = 1 ] || rm -f "$CRED"; rm -rf /dev/shm/kltn-push.*' EXIT
URL="https://github.com/$REPO_SLUG.git"
GITC=(git -c credential.helper="store --file $CRED" -c user.name=verstecktH0311 -c user.email=23520414@gm.uit.edu.vn
      -c http.postBuffer=524288000 -c core.compression=1)
GIT_TERMINAL_PROMPT=0 "${GITC[@]}" ls-remote "$URL" >/dev/null || { log "không truy cập được $URL (repo/token?)"; exit 1; }

for i in "${!batches[@]}"; do
  n=$((i+1)); br="results-part-$(printf %02d $n)"
  GD="$(mktemp -d /dev/shm/kltn-push.XXXXXX)"
  export GIT_DIR="$GD" GIT_WORK_TREE="$ROOT"
  git init -q; git checkout -q --orphan "$br"
  (cd "$ROOT" && git add -f -- ${batches[$i]})
  nfiles=$(git diff --cached --name-only | wc -l)
  "${GITC[@]}" commit -q -m "results đợt $n/${#batches[@]} ($nfiles file), snapshot $(date -u +%Y-%m-%dT%H:%MZ)"
  log "đẩy đợt $n/${#batches[@]} -> nhánh $br ($nfiles file)"
  GIT_TERMINAL_PROMPT=0 "${GITC[@]}" push -q --force "$URL" "$br:$br"
  unset GIT_DIR GIT_WORK_TREE; rm -rf "$GD"
done
log "xong: ${#batches[@]} nhánh results-part-* trên $REPO_SLUG"
