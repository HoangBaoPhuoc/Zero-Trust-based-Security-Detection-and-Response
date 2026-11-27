#!/usr/bin/env bash
# AWS-only part of deploy_observability_response (OpenStack promtail deliberately NOT touched).
set -euo pipefail
cd "$(dirname "$0")/../.."
source scripts/deploy-app.sh
deploy_vault_and_seed_secrets
kaws apply -f "$REPO_ROOT/k8s/plg-stack/loki-configmap.yaml"
kaws apply -f "$REPO_ROOT/k8s/plg-stack/loki.yaml"
wait_deployment "$AWS_CONTEXT" plg-stack loki 240s
kaws create secret generic grafana-smtp-secret -n plg-stack --from-literal=password="${GRAFANA_SMTP_PASSWORD:-}" --dry-run=client -o yaml | kaws apply -f -
if ! kaws get secret grafana-admin-secret -n plg-stack >/dev/null 2>&1; then
  kaws create secret generic grafana-admin-secret -n plg-stack --from-literal=admin-user="${GRAFANA_ADMIN_USER:-admin}" --from-literal=admin-password="${GRAFANA_ADMIN_PASSWORD:-$(openssl rand -base64 24)}"
fi
provision_grafana_configmaps
kaws apply -f "$REPO_ROOT/k8s/plg-stack/grafana.yaml"
wait_deployment "$AWS_CONTEXT" plg-stack grafana 240s
kaws apply -f "$REPO_ROOT/k8s/plg-stack/promtail-daemonset.yaml"
wait_daemonset "$AWS_CONTEXT" plg-stack promtail 240s
kaws apply -f "$REPO_ROOT/k8s/plg-stack/incident-analyzer.yaml"
wait_deployment "$AWS_CONTEXT" plg-stack mailhog 180s
wait_deployment "$AWS_CONTEXT" plg-stack incident-analyzer 240s
kaws apply -f "$REPO_ROOT/k8s/monitoring/prometheus.yaml"
wait_deployment "$AWS_CONTEXT" monitoring prometheus 240s
echo OBS_AWS_DONE
