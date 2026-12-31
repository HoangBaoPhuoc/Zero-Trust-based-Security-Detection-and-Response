#!/usr/bin/env bash
# Pod lạ ở OpenStack có vào được Postgres không, kể cả khi gọi vòng qua NodePort của node khác?
# tests/netpol_matrix.sh chỉ gọi thẳng IP pod nên không thấy đường vòng này.
# Kỳ vọng: mọi ô BLOCKED. Pod tạm nằm ở namespace eval-bench và được xóa khi thoát.
#   bash tests/netpol_nodeport_probe.sh
set -uo pipefail
C="${OS_CONTEXT:-ctx-openstack}"; NS="${PROBE_NS:-eval-bench}"; IMG="${PROBE_IMAGE:-curlimages/curl:8.10.1}"
k() { kubectl --context "$C" "$@"; }
k get ns "$NS" >/dev/null 2>&1 || { echo "Thiếu namespace $NS" >&2; exit 2; }
PGIP="$(k -n crapi get pod -l app=postgresdb -o jsonpath='{.items[0].status.podIP}')"
PGNODE="$(k -n crapi get pod -l app=postgresdb -o jsonpath='{.items[0].spec.nodeName}')"
mapfile -t NODES < <(k get nodes -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.status.addresses[?(@.type=="InternalIP")].address}{"\n"}{end}')
[[ -n "$PGIP" && ${#NODES[@]} -gt 0 ]] || { echo "Không đọc được pod Postgres hoặc danh sách node" >&2; exit 2; }
trap 'k -n "$NS" delete pod -l app=nodeport-probe --wait=false >/dev/null 2>&1' EXIT
echo "Postgres: $PGIP trên $PGNODE"; reached=0; total=0
for entry in "${NODES[@]}"; do
  read -r node _ <<<"$entry"; pod="nodeport-probe-$node"
  k -n "$NS" run "$pod" --image="$IMG" --restart=Never --labels=app=nodeport-probe \
    --annotations=sidecar.istio.io/inject=false --overrides="{\"spec\":{\"nodeName\":\"$node\"}}" --command -- sleep 600 >/dev/null
  k -n "$NS" wait --for=condition=Ready "pod/$pod" --timeout=90s >/dev/null || { echo "$pod không lên" >&2; exit 2; }
  targets=("pod:$PGIP:5432"); for e in "${NODES[@]}"; do read -r n ip <<<"$e"; targets+=("NodePort-$n:$ip:30432"); done
  for t in "${targets[@]}"; do
    IFS=: read -r name ip port <<<"$t"
    k -n "$NS" exec "$pod" -- curl -s -o /dev/null -m 4 "http://$ip:$port/"; rc=$?; total=$((total + 1))
    if [[ $rc -eq 7 || $rc -eq 28 ]]; then v=BLOCKED; else v=REACHED; reached=$((reached + 1)); fi
    printf '%-24s -> %-32s %s (curl %s)\n' "$node" "$name" "$v" "$rc"
  done
done
echo "Lọt: $reached/$total"; [[ $reached -eq 0 ]]
