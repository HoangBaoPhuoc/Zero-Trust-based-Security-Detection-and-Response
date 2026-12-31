#!/usr/bin/env bash
# Every 2 h, push ONLY the live H6 campaign folder to the PRIVATE repo verstecktH0311/kltn-data, branch h6-live
# (one orphan snapshot, force-pushed each time; git-dir in RAM). Waits for ~/.gh-cred-tmp (created by the repo owner,
# line https://<user>:<token>@github.com). Never deletes the credential file. Read-only on the campaign folder.
# usage: push_h6_live.sh <campaign-dir> [interval-seconds]
set -u
OUT="$1"; EVERY="${2:-7200}"; SLUG=verstecktH0311/kltn-data; BR=h6-live; CRED="$HOME/.gh-cred-tmp"
LOG="$OUT/push-live.log"; log() { echo "$(date -u +%FT%TZ) $*" | tee -a "$LOG"; }
until [ -f "$CRED" ]; do sleep 60; done
for _once in 1; do
  GD="$(mktemp -d /dev/shm/h6-push.XXXXXX)"
  GITC=(git -c credential.helper="store --file $CRED" -c user.name=h6-backup -c user.email=h6-backup@localhost -c http.postBuffer=524288000)
  (
    export GIT_DIR="$GD" GIT_WORK_TREE="$OUT" GIT_TERMINAL_PROMPT=0
    git init -q && git checkout -q --orphan "$BR" && git add -f -A . \
      && "${GITC[@]}" commit -q -m "H6 live snapshot $(date -u +%FT%TZ)" \
      && "${GITC[@]}" push -q --force "https://github.com/$SLUG.git" "$BR:$BR"
  ) && log "FINAL pushed $(du -sh "$OUT" | cut -f1) to $SLUG:$BR" || log "PUSH FAILED (check token/repo); will retry next round"
  rm -rf "$GD"; true
done
