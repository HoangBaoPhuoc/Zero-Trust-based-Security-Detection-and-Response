#!/usr/bin/env bash
# Push the evaluation logs and results to the PRIVATE repo verstecktH0311/kltn-data (asked for by the user, 26/12).
# One orphan snapshot per branch, git-dir in RAM, nothing in the work tree is changed.
# Left out: files holding the lab password, Terraform state, key files, Python caches. Stops if a token/key is found.
# usage: push_kltn_data.sh [--dry]      needs a valid ~/.gh-cred-tmp (https://<user>:<token>@github.com)
set -u
R=$HOME/Zero-Trust-based-Security-Detection-and-Response; SLUG=verstecktH0311/kltn-data; BR=eval-20261226
CRED=$HOME/.gh-cred-tmp; DRY=${1:-}; export GIT_TERMINAL_PROMPT=0
say() { echo "$(date -u +%FT%TZ) $*"; }
G=$(mktemp -d /dev/shm/kltn-eval.XXXXXX); PWF=$(mktemp /dev/shm/.p.XXXXXX); trap 'rm -rf "$G" "$PWF"' EXIT
GITC=(git -c credential.helper= -c credential.helper="store --file $CRED" -c user.name=eval-backup -c user.email=eval-backup@localhost -c http.postBuffer=524288000 -c core.compression=1)
if [ "$DRY" != --dry ]; then
  code=$(curl -s -o /dev/null -w '%{http_code}' https://api.github.com/repos/$SLUG)
  [ "$code" = 404 ] || { say "STOP: repo answers $code without login, so it may be public"; exit 3; }
  "${GITC[@]}" ls-remote --heads "https://github.com/$SLUG.git" > "$G.heads" 2>/dev/null || { rm -f "$G.heads"; say "STOP: GitHub refused the token"; exit 4; }
  say "remote branches: $(awk '{print $2}' "$G.heads" | sed 's#refs/heads/##' | tr '\n' ' ')"; rm -f "$G.heads"
fi
cd "$R" || exit 1
grep -hoE "PASS(WORD)?[A-Z_]*=['\"]?[^'\" ]+|PW[A-Z_]*=['\"]?[^'\" ]+" b2/bg_start_b2.sh | sed -E "s/^[A-Z_]+=['\"]?//" | grep -v '^\$' | awk 'length($0)>5' | sort -u > "$PWF"
[ -s "$PWF" ] || { say "STOP: could not read the password to filter on"; exit 5; }
export GIT_DIR=$G GIT_WORK_TREE=$R
git init -q; git config gc.auto 0; git config core.compression 1; git checkout -q --orphan "$BR"
PATHS=(eval-results b1 b2 ml/posthoc_pooled_blockcv_rf_20261226.py ml/final_model_rf_20261226.py ml/rf_vs_xgb_summary_20261226.py ml/rf_on_b1_20261226.py train/final-xgb-20261223)
PATHS+=(results/campaign-h6-20261216T1506Z/destroy.log)
while read -r d; do PATHS+=("results/$d"); done < <(find results -mindepth 1 -maxdepth 1 -newermt '2026-12-16 18:00' -not -name 'campaign-h6-20261216T1506Z' -not -name 'campaign-h7-20261222T0133Z' -printf '%f\n' | sort)
nice git add -f -- "${PATHS[@]}" || { say "STOP: git add failed"; exit 6; }
git ls-files -z | grep -zE '(^|/)__pycache__/|\.pyc$|\.tfstate|\.(key|pem)$|(^|/)\.env|kubeconfig|\.partial$|\.zip$|\.tar(\.gz)?$' > "$G/out.z"
nice git grep --cached -zlF -f "$PWF" >> "$G/out.z"; [ $? -le 1 ] || { say "STOP: password scan failed"; exit 7; }
sort -zu "$G/out.z" -o "$G/out.z"; [ -s "$G/out.z" ] && git update-index --force-remove -z --stdin < "$G/out.z"
say "left out $(tr '\0' '\n' < "$G/out.z" | grep -c .) files:"; tr '\0' '\n' < "$G/out.z" | sed 's/^/   /'
RE='eyJ[A-Za-z0-9_-]{20,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----'
bad=$(nice git grep --cached -lE -e "$RE"); [ $? -le 1 ] || { say "STOP: token scan failed"; exit 7; }
again=$(git grep --cached -lF -f "$PWF"); [ $? -eq 1 ] || { say "STOP: password still present or scan failed: $again"; exit 7; }
badgz=$(git ls-files -z -- '*.gz' | nice xargs -0 -r zgrep -lE "$RE" 2>/dev/null | head -20)
badpw=$(git ls-files -z -- '*.gz' | nice xargs -0 -r zgrep -lFf "$PWF" 2>/dev/null | head -20)
[ -z "$bad$badgz$badpw" ] || { say "STOP: secret-like content in:"; printf '%s\n' "$bad" "$badgz" "$badpw"; exit 7; }
"${GITC[@]}" commit -q -m "Evaluation logs and results, snapshot $(date -u +%FT%TZ)" -m "Co-Authored-By: Claude Code <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_014rM9D4ZT3JaC8QPfBnkS7e" || exit 8
n=$(git ls-files | wc -l); sz=$(du -sm "$G" | cut -f1); say "snapshot $(git rev-parse --short HEAD): $n files, $sz MB packed"
[ "$DRY" = --dry ] && { git ls-files | cut -d/ -f1-2 | sort | uniq -c | sort -rn | head -40; exit 0; }
"${GITC[@]}" push -q --force "https://github.com/$SLUG.git" "$BR:$BR" || { say "PUSH FAILED"; exit 9; }
r=$("${GITC[@]}" ls-remote "https://github.com/$SLUG.git" "refs/heads/$BR" | cut -f1)
[ "$r" = "$(git rev-parse HEAD)" ] && say "PUSHED and checked: $SLUG branch $BR = ${r:0:7}" || { say "MISMATCH after push"; exit 10; }
