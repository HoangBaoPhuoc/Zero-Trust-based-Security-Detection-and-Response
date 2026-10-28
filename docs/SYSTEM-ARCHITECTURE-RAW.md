# ZTLab — Kiến trúc hệ thống (raw data từ hệ thống đang chạy)

> Nguồn: `kubectl` trên `ctx-aws` / `ctx-openstack` ngày **2026-10-27**, cộng manifest/Terraform/Ansible trong repo.
> Mục tiêu: đủ dữ liệu thô để vẽ **sơ đồ hạ tầng, triển khai, mạng, luồng request, luồng quản trị, luồng danh tính, luồng giám sát**.
> Không chứa secret. Giá trị cấu hình nhạy cảm chỉ ghi tên, không ghi nội dung.
> Chú thích: `[live]` = đo từ cluster đang chạy; `[repo]` = đọc từ manifest/code, chưa kiểm chứng live.

---

## 0. Tóm tắt một trang

Hệ thống là lab **Zero Trust đa đám mây**. Ứng dụng nghiệp vụ là **crAPI** (OWASP) được tách ra hai cloud:

| Cloud | Vai trò | Cluster |
|---|---|---|
| AWS `ap-southeast-1` | Biên vào (Istio edge → WAF → BFF), các service stateless, Mongo/Redis, OPA, Vault, **toàn bộ stack quan sát (Loki/Grafana/Prometheus/incident-analyzer)** | k3s `ctx-aws` (3 node) |
| OpenStack Epoxy AIO (Kolla 2025.1) | **Danh tính** (Keycloak + OpenLDAP), `crapi-identity`, Postgres | k3s `ctx-openstack` (3 node) |

Nối hai cloud bằng **WireGuard** giữa 2 gateway. Danh tính workload = **SPIRE** (trust domain `ztlab.local`, mỗi cluster có 1 spire-server riêng, chung 1 upstream Root CA). Mọi hop service-to-service qua **Istio mTLS STRICT** + **OPA ext_authz** (default deny). Log đi về **Loki** (AWS), cảnh báo qua **Grafana → incident-analyzer → MailHog**.

---

## 1. Hạ tầng tầng thấp (VM / mạng)

### 1.1 AWS (Terraform `terraform/aws`, region `ap-southeast-1`) `[repo]` + `[live]` cho k3s

VPC `10.10.0.0/16`

| Subnet | CIDR | Chứa |
|---|---|---|
| DMZ | `10.10.0.0/24` | `aws_gateway` (WireGuard server, public IP `54.169.113.212`) |
| Private | `10.10.1.0/24` | k3s master `10.10.1.10`, worker-1 `10.10.1.11`, worker-2 `10.10.1.12`, `aws_security` `10.10.1.20` |
| Restricted A | `10.10.2.0/24` | `aws_loki` VM `10.10.2.10` (SIEM VM) |
| Restricted B | `10.10.3.0/24` | (dự phòng) |
| Management | `10.10.4.0/24` | `aws_bastion` `10.10.4.10` (public IP `13.229.180.41`) |

Truy cập SSH: máy deployer → `aws_bastion` (ProxyJump) → các VM private. Kubeconfig qua SSH tunnel (`scripts/k8s-tunnel.sh`): `ctx-aws` → `localhost:6444`, `ctx-openstack` → `localhost:6445`.

Instance type mặc định: gateway/worker/security/siem/bastion `t3.micro`, master `t3.small`. Node k3s `[live]`: mỗi node 2 vCPU, ~3.9 GiB RAM, Ubuntu 22.04, k3s `v1.29.3+k3s1`, containerd 1.7.11.

Security Group AWS `[repo]`:

| SG | Inbound chính |
|---|---|
| `ztlab-sg-dmz` | UDP 51820 (WireGuard) từ `0.0.0.0/0`; TCP 443 từ `0.0.0.0/0`; TCP 22 từ `admin_ip`; all từ `10.10.0.0/16` |
| `ztlab-sg-private` | 8080/443 từ DMZ; 6443 (k3s API) trong `10.10.1.0/24`; 8081 (SPIRE) từ private+mgmt; 22 từ bastion `10.10.4.10/32`; 9090 từ restricted-A; all từ `10.10.1.0/24` + `10.44.0.0/16`; **30000-32767 (NodePort) từ `192.168.101.0/24`, `10.200.0.0/24`, IP private gateway** |
| `ztlab-sg-restricted` | 3100 (Loki) từ private+mgmt; 3000 (Grafana) chỉ từ bastion; 22 từ mgmt |

Ghi chú: 2 VM `aws_security` và `aws_loki` có trong inventory nhưng **không chạy workload k8s** (Loki và các thành phần bảo mật thật chạy như pod trong k3s). `[live]` không thấy workload trên chúng qua kubectl.

### 1.2 OpenStack (Terraform `terraform/openstack`, Kolla-Ansible 2025.1 "Epoxy")

Host OpenStack AIO: `br-mgmt` `172.16.99.10/24`, VIP Keystone `172.16.99.250:5000`, `br-exnat` `172.10.10.1/24` (NAT ra `ens4`). External network `public1` (flat, physnet1, `172.10.10.0/24`, pool `.100-.200`).

| Network | CIDR | Chứa |
|---|---|---|
| `zta-dmz-network` | `192.168.100.0/24` | `os-gateway` NIC DMZ `192.168.100.10`; floating IP `172.10.10.120` |
| `zta-private-network` | `192.168.101.0/24` | `os-gateway` (`192.168.101.1`), k3s master `.11`, worker-1 `.12`, worker-2 `.13` |
| `zta-identity-network` | `192.168.102.0/24` | NIC thứ 3 của `os-gateway` |

Router `zta-edge-router` nối DMZ ra `public1`. 5 VM: `os-gateway`, `os-k3s-master`, `os-k3s-worker-1`, `os-k3s-worker-2` (+ SG `neutron-sg-os-dmz|private|identity`). Node k3s `[live]`: 2 vCPU, ~4 GiB, Ubuntu 22.04, k3s v1.29.3.

Security Group OpenStack `[repo]`: DMZ — TCP 443, TCP 22 từ `aio_provider_cidr`, **UDP 51820** (WireGuard); Private — 6443, 10250, **UDP 8472 (flannel VXLAN)**, 8081 (SPIRE), 22 từ gateway, **NodePort 30000-32767 từ gateway (nguồn đã SNAT)**, 3100, 53/udp, 80, 443.

### 1.3 Liên kết xuyên cloud — WireGuard (`ansible/playbooks/wireguard.yml`, templates `wg0-*.j2`)

| Thuộc tính | AWS gateway (server) | OpenStack gateway (client) |
|---|---|---|
| IP trong tunnel | `10.200.0.1/24` | `10.200.0.2/24` |
| Endpoint | `54.169.113.212:51820/udp` | khởi tạo kết nối ra AWS, keepalive 25s |
| AllowedIPs (peer) | `10.200.0.2/32, 10.10.4.0/24, 10.10.5.0/24, 192.168.101.0/24, 192.168.102.0/24` | `10.200.0.0/24, 10.10.1.0/24, 10.10.2.0/24, 10.10.3.0/24, 10.42.0.0/16, 10.43.0.0/16` |
| NAT | MASQUERADE ra NIC chính | MASQUERADE ra NIC chính + `ens4` + `ens5`; DNAT `wg0:30080 → 192.168.101.11:30080` |

**Hai cluster dùng chung pod CIDR `10.42.0.0/16` và service CIDR `10.43.0.0/16`** (chồng lấn). Vì vậy mọi lời gọi xuyên cloud **không dùng pod IP** mà đi qua **NodePort của node master + SNAT ở gateway**.

---

## 2. Cluster k3s — node và workload

### 2.1 `ctx-aws` — 3 node `[live]`

| Node | Role | IP | Pod ứng dụng chạy trên node |
|---|---|---|---|
| `ip-10-10-1-10` | control-plane | 10.10.1.10 | bff, waf, crapi-workshop, opa-server (1/3), incident-analyzer, gatekeeper-audit, gatekeeper-controller (1/3), coredns, local-path-provisioner, metrics-server, promtail, spire-agent, CronJob pods |
| `ip-10-10-1-11` | worker | 10.10.1.11 | mongodb-0, istiod, traefik, opa-server (1/3), gatekeeper-controller (1/3), promtail, spire-agent |
| `ip-10-10-1-12` | worker | 10.10.1.12 | **spire-server**, vault-0, loki, grafana, mailhog (SOC), prometheus, istio-ingressgateway, redis, crapi-web, crapi-community, opa-server (1/3), gatekeeper-controller (1/3), promtail, spire-agent |

### 2.2 `ctx-aws` — Namespace → workload chi tiết `[live]`

| Namespace | Workload | Kind / replicas | Image | Container (sidecar) | ServiceAccount | Cổng |
|---|---|---|---|---|---|---|
| `istio-system` | istiod | Deploy 1 | `istio/pilot:1.22.3` | discovery | istiod | 15010, 15012, 15014, 443/15017 |
| `istio-system` | istio-ingressgateway | Deploy 1 | `istio/proxyv2:1.22.3` | istio-proxy | `istio-ingressgateway-service-account` | **8443** (HTTPS mTLS thiết bị) |
| `crapi` | waf | Deploy 1 | `owasp/modsecurity-crs@sha256:1503…` | waf + istio-proxy | waf | 8080 (PARANOIA=1, ANOMALY in 5/out 4) |
| `crapi` | bff | Deploy 1 | `ztlab/bff:1.0.0` (code `services/bff`) | bff + istio-proxy | bff | 8080 |
| `crapi` | crapi-web | Deploy 1 | `crapi/crapi-web@sha256:b27d…` | crapi-web + istio-proxy | crapi-web | 80 (mTLS PERMISSIVE) |
| `crapi` | crapi-community | Deploy 1 | `crapi/crapi-community@sha256:8ba0…` | + istio-proxy | crapi-community | 8087 |
| `crapi` | crapi-workshop | Deploy 1 | `crapi/crapi-workshop@sha256:d4d2…` | + istio-proxy | crapi-workshop | 8000 |
| `crapi` | opa-server | Deploy **3** | `openpolicyagent/opa@sha256:1792…` | opa + istio-proxy | opa | 8181 (REST), 9191 (gRPC ext_authz) |
| `crapi` | mongodb-0 | StatefulSet 1 | `mongo@sha256:4be7…` | mongodb | default | 27017, PVC 4Gi |
| `crapi` | redis | Deploy 1 | `redis:7-alpine` | redis | default | 6379, PVC 2Gi |
| `crapi` | CronJob `opa-jwks-fetcher` | `*/5 * * * *` | `alpine/k8s:1.31.13` | + sidecar | opa-jwks-fetcher | → Keycloak JWKS |
| `crapi` | CronJob `posture-agent` | `*/2 * * * *` | `alpine/k8s:1.31.13` | – | posture-agent | → Loki push |
| `spire` | spire-server | Deploy 1 | `ghcr.io/spiffe/spire-server:1.9.4` | spire-server (hostNetwork, trên node-12) | spire-server | NodePort **30900 → 8081** |
| `spire` | spire-agent | DaemonSet (3) | `ghcr.io/spiffe/spire-agent:1.9.4` | spire-agent | spire-agent | socket workload API |
| `spire` | CronJob `security-healthcheck` | `*/1 * * * *` | `alpine/k8s:1.31.13` | – | – | kiểm SPIRE agent, OPA :8181, Loki push |
| `vault` | vault-0 | StatefulSet 1 | `hashicorp/vault:1.17` | vault | vault | 8200, PVC 1Gi |
| `plg-stack` | loki | Deploy 1 | `grafana/loki:3.1.0` | loki | default | 3100, **NodePort 31000**, PVC 10Gi |
| `plg-stack` | grafana | Deploy 1 | `grafana/grafana:11.3.0` | grafana | default | 3000, PVC 5Gi |
| `plg-stack` | promtail | DaemonSet (3) | `grafana/promtail:3.1.0` | promtail | promtail | → Loki push |
| `plg-stack` | incident-analyzer | Deploy 1 | `ztlab/incident-analyzer:1.0.0` (`services/incident-analyzer`) | incident-analyzer | incident-analyzer | 8080, PVC 1Gi |
| `plg-stack` | mailhog (SOC) | Deploy 1 | `crapi/mailhog@sha256:015c…` | mailhog | default | 1025 SMTP, 8025 UI |
| `monitoring` | prometheus | Deploy 1 | `prom/prometheus:v2.51.0` | prometheus + istio-proxy | prometheus | 9090, PVC 10Gi |
| `gatekeeper-system` | gatekeeper-controller-manager | Deploy 3 | `openpolicyagent/gatekeeper:v3.16.3` | manager | gatekeeper-admin | 443 (webhook) |
| `gatekeeper-system` | gatekeeper-audit | Deploy 1 | idem | manager | gatekeeper-admin | – |
| `kube-system` | traefik | Deploy 1 (+svclb ×3) | `rancher/mirrored-library-traefik:2.10.5` | traefik | traefik | LoadBalancer 80/443 (NodePort 30892/32189) |
| `kube-system` | coredns, metrics-server, local-path-provisioner | Deploy 1 | rancher mirrored | – | – | 53, 443 |

### 2.3 `ctx-openstack` — 3 node `[live]`

| Node | Role | IP | Pod ứng dụng |
|---|---|---|---|
| `os-k3s-master` | control-plane | 192.168.101.11 | **postgresdb-0, openldap, crapi-identity, mailhog, opa-server (1/3), spire-server**, spire-agent, promtail, coredns, traefik-svclb |
| `os-k3s-worker-1` | worker | 192.168.101.12 | istiod, opa-server (1/3), spire-agent, promtail |
| `os-k3s-worker-2` | worker | 192.168.101.13 | **keycloak, keycloak-db**, traefik, opa-server (1/3), spire-agent, promtail, CronJob pods |

### 2.4 `ctx-openstack` — Namespace → workload chi tiết `[live]`

| Namespace | Workload | Kind / replicas | Image | Container | ServiceAccount | Cổng |
|---|---|---|---|---|---|---|
| `istio-system` | istiod | Deploy 1 | `istio/pilot:1.22.3` | discovery | istiod | 15012… (**không có ingressgateway**) |
| `identity` | keycloak | Deploy 1 | `quay.io/keycloak/keycloak:24.0.3` | keycloak + istio-proxy | keycloak | 8080, **NodePort 30091** |
| `identity` | keycloak-db | Deploy 1 | `postgres:16-alpine` | postgres | default | 5432, PVC 5Gi |
| `identity-directory` | openldap | Deploy 1 | `osixia/openldap:1.5.0` | openldap | default | 389 (ns **không bật mesh**) |
| `crapi` | crapi-identity | Deploy 1 | `crapi/crapi-identity@sha256:5d1d…` | + istio-proxy | crapi-identity | 8080, **NodePort 30090** |
| `crapi` | postgresdb-0 | StatefulSet 1 | `postgres@sha256:156f…` | postgres | default | 5432, **NodePort 30432**, PVC 8Gi |
| `crapi` | opa-server | Deploy **3** | `openpolicyagent/opa@sha256:1792…` | opa + istio-proxy | opa | 8181, 9191 |
| `crapi` | mailhog | Deploy 1 | `crapi/mailhog@sha256:015c…` | mailhog | default | 1025, 8025 |
| `crapi` | Job `crapi-seed` | Completed | – | + sidecar | crapi-seed | seed victim/xe |
| `crapi` | CronJob `posture-agent` | `*/2 * * * *` | `alpine/k8s:1.31.13` | – | posture-agent | → Loki AWS |
| `spire` | spire-server | Deploy 1 (hostNetwork trên master) | `spire-server:1.9.4` | spire-server | spire-server | NodePort 30900 → 8081 |
| `spire` | spire-agent | DaemonSet (3) | `spire-agent:1.9.4` | spire-agent | spire-agent | – |
| `spire` | CronJob `security-healthcheck` | `*/1 * * * *` | `alpine/k8s:1.31.13` | – | – | – |
| `plg-stack` | promtail | DaemonSet (3 pod: master, worker-1, worker-2) | `promtail:3.1.0` | promtail | promtail | push → `http://10.10.1.10:31000/loki/api/v1/push` (xuyên WireGuard) |
| `kube-system` | traefik (LoadBalancer 80/443, NodePort 31964/30358), coredns, metrics-server, local-path-provisioner | – | rancher mirrored | – | – | – |

Không có trên cluster OpenStack: Vault, Loki, Grafana, Prometheus, Gatekeeper, istio-ingressgateway, waf, bff.

---

## 3. Service / Endpoint (raw)

### 3.1 `ctx-aws` — Service `[live]`

| NS | Service | Type | ClusterIP | Port → targetPort | NodePort |
|---|---|---|---|---|---|
| spire | spire-server | NodePort | 10.43.183.118 | 8081 → 8081 | **30900** |
| istio-system | istio-ingressgateway | ClusterIP | 10.43.88.64 | 8443 → 8443 | – |
| istio-system | istiod | ClusterIP | 10.43.42.2 | 15010, 15012, 443→15017, 15014 | – |
| crapi | waf | ClusterIP | 10.43.12.130 | 8080 → http | – |
| crapi | bff | ClusterIP | 10.43.44.101 | 8080 | – |
| crapi | crapi-web | ClusterIP | 10.43.190.71 | 80 | – |
| crapi | crapi-community | ClusterIP | 10.43.238.139 | 8087 | – |
| crapi | crapi-workshop | ClusterIP | 10.43.123.100 | 8000 | – |
| crapi | opa-service | ClusterIP | 10.43.110.52 | 8181, 9191 | – |
| crapi | mongodb | ClusterIP | 10.43.224.10 | 27017 | – |
| crapi | redis | ClusterIP | 10.43.33.135 | 6379 | – |
| crapi | **crapi-identity-openstack** | ClusterIP (selector-less, Endpoints tay) | 10.43.89.72 | 30090 | – → Endpoints `192.168.101.11:30090` |
| crapi | **postgresdb-openstack** | ClusterIP (Endpoints tay) | 10.43.163.15 | 30432 | – → `192.168.101.11:30432` |
| crapi | **keycloak-openstack** | ClusterIP (Endpoints tay) | 10.43.4.99 | 30091 | – → `192.168.101.11:30091` |
| vault | vault | ClusterIP | 10.43.57.57 | 8200 | – |
| plg-stack | loki | NodePort | 10.43.153.178 | 3100 | **31000** |
| plg-stack | grafana | ClusterIP | 10.43.68.48 | 3000 | – |
| plg-stack | incident-analyzer | ClusterIP | 10.43.136.159 | 8080 | – |
| plg-stack | mailhog | ClusterIP | 10.43.19.74 | 1025, 8025 | – |
| monitoring | prometheus | ClusterIP | 10.43.43.138 | 9090 | – |
| kube-system | traefik | LoadBalancer | 10.43.144.14 | 80, 443 | 30892, 32189 (LB IP = 3 node) |
| gatekeeper-system | gatekeeper-webhook-service | ClusterIP | 10.43.79.31 | 443 | – |

### 3.2 `ctx-openstack` — Service `[live]`

| NS | Service | Type | ClusterIP | Port | NodePort |
|---|---|---|---|---|---|
| identity | keycloak | NodePort | 10.43.225.124 | 8080 | **30091** |
| identity | keycloak-db | ClusterIP | 10.43.12.17 | 5432 | – |
| identity-directory | openldap | ClusterIP | 10.43.228.94 | 389 | – |
| crapi | crapi-identity | NodePort | 10.43.126.172 | 8080 | **30090** |
| crapi | postgresdb | NodePort | 10.43.70.199 | 5432 | **30432** |
| crapi | opa-service | ClusterIP | 10.43.170.246 | 8181, 9191 | – |
| crapi | mailhog | ClusterIP | 10.43.95.249 | 1025, 8025 | – |
| spire | spire-server | NodePort | 10.43.231.68 | 8081 | **30900** |
| istio-system | istiod | ClusterIP | 10.43.73.175 | 15010, 15012, 443, 15014 | – |
| kube-system | traefik | LoadBalancer | 10.43.29.105 | 80, 443 | 31964, 30358 |

### 3.3 Điểm vào từ bên ngoài (ingress thật sự)

Không có Ingress k8s chuẩn (`No resources found`). Có hai cơ chế:

1. **Traefik IngressRoute** (entryPoint `web` :80), match theo Host `[live]`:

| Cluster | Host | → Service | Port |
|---|---|---|---|
| aws | `grafana.ztlab.local` | plg-stack/grafana | 3000 |
| aws | `prometheus.ztlab.local` | monitoring/prometheus | 9090 |
| aws | `incident-analyzer.ztlab.local` | plg-stack/incident-analyzer | 8080 |
| aws | `/dashboard`, `/api` | traefik `api@internal` | – |
| openstack | `keycloak.ztlab.local` và `localhost` | identity/keycloak | 8080 |
| openstack | `mailhog.ztlab.local` | crapi/mailhog | 8025 |

2. **Istio Gateway** `crapi-edge-gateway` (ns crapi, selector `istio: ingressgateway`): host `crapi.ztlab.local`, cổng **8443 HTTPS, TLS MUTUAL** (`credentialName: edge-gateway-tls`, min TLS 1.2, verify client cert bằng **Device CA**). VirtualService → `waf.crapi.svc.cluster.local:8080`. EnvoyFilter `edge-gateway-device-cert-header` gắn header chứng thư thiết bị; EnvoyFilter `waf-strip-forged-device-cert-header` xoá header giả mạo ở WAF.

Với lab này không có LB công khai: người dùng/quản trị vào qua **`kubectl port-forward`** do `scripts/open-admin-uis.sh` mở (bảng 6.2).

---

## 4. Danh tính & chính sách

### 4.1 SPIRE (trust domain `ztlab.local`)

- Hai spire-server độc lập (1 trên mỗi cluster), **chung upstream Root CA** ở đĩa (`spire/root-ca/ca.key|ca.crt`, secret `spire-upstream-ca`). Bundle phân phối qua ConfigMap `spire-bundle`. Agent attest node qua server NodePort **30900 → 8081**. Datastore hostPath `/opt/spire/data/server`.
- Node alias (parent): AWS `spiffe://ztlab.local/nodes/aws-k3s`, OpenStack `spiffe://ztlab.local/nodes/os-k3s`.
- Registration entries `[repo: scripts/spire-entries.generated.sh]` (đã kiểm: AWS 9, OpenStack 5):

| SPIFFE ID | ns | ServiceAccount |
|---|---|---|
| `…/aws/waf` | crapi | waf |
| `…/aws/bff` | crapi | bff |
| `…/aws/crapi-web` | crapi | crapi-web |
| `…/aws/crapi-community` | crapi | crapi-community |
| `…/aws/crapi-workshop` | crapi | crapi-workshop |
| `…/aws/opa` | crapi | opa |
| `…/aws/opa-jwks-fetcher` | crapi | opa-jwks-fetcher |
| `…/aws/edge-gateway` | istio-system | istio-ingressgateway-service-account |
| `…/aws/prometheus` | monitoring | prometheus |
| `…/openstack/crapi-identity` | crapi | crapi-identity |
| `…/openstack/opa` | crapi | opa |
| `…/openstack/keycloak` | identity | keycloak |
| `…/openstack/kc-admin-setup` | identity | kc-admin-setup |
| `…/openstack/crapi-seed` | crapi | crapi-seed |

### 4.2 Istio `[live]`

- Mesh config: `trustDomain: ztlab.local`, `extensionProviders: opa-ext-authz` = gRPC `opa-service.crapi.svc.cluster.local:9191`; access log JSON (có `svid` = `DOWNSTREAM_PEER_URI_SAN`); Prometheus merge.
- **PeerAuthentication**: ns `crapi` default **STRICT**; `opa-strict`, `bff-strict`, `waf-strict` STRICT; `crapi-web-permissive` PERMISSIVE; ns `identity`: `keycloak-strict` STRICT.
- **AuthorizationPolicy**: `CUSTOM` provider `opa-ext-authz` (rules `[{}]`, tức mọi request) cho: bff, crapi-community, crapi-workshop, crapi-identity (cả 2 cluster, trừ waf trên aws), keycloak (ns identity). `waf-opa-authz` (AWS). `opa-inbound-allow` (ALLOW theo SPIFFE vào OPA :9191, :8181 chỉ `GET /health`).
- **DestinationRule** (ISTIO_MUTUAL + `subjectAltNames` pin SPIFFE): `bff-custom-san`, `waf-custom-san`, `crapi-web/community/workshop/identity-custom-san`, `opa-service-mtls`, `crapi-identity-openstack-mtls` (SAN `spiffe://ztlab.local/openstack/crapi-identity`), `keycloak-openstack-mtls`; `mailhog-plaintext`, `postgresdb-openstack-plaintext` = TLS DISABLE. Trên OpenStack: `keycloak-custom-san`, `opa-service-mtls`, các `*-custom-san`.

### 4.3 OPA (Rego, `opa/crapi-policies`) — 3 replica mỗi cluster

| File | Package | Nội dung |
|---|---|---|
| `zta_crapi.rego` | `zta.crapi.authz` | `default allow := false`. `allow` nếu: `public_path`, hoặc `internal_service_request`, hoặc (**`valid_jwt` ∧ ACL theo SPIFFE ∧ RBAC ∧ device_trust_ok ∧ step_up_ok**). JWT verify bằng JWKS từ ConfigMap `opa-jwks-data` (issuer `http://keycloak.ztlab.local:8180/realms/ztlab`, kiểm `exp`). Tín hiệu động: `x-device-posture == compliant`, `x-device-trust != suspicious`, `acr == "high"` cho hành động nhạy cảm. |
| `service_acl.rego` | `zta.crapi.generated` | ACL service-to-service **sinh tự động** từ `policy/service-graph-crapi.yaml` (`scripts/gen-rego-acl.py`). |
| `crosscloud_crapi.rego` | `zta.crapi.crosscloud` | Policy cho OPA phía OpenStack (identity/keycloak): ACL + posture, "Keycloak guard". |

Nguồn sự thật duy nhất: `policy/service-graph-crapi.yaml` → sinh Rego + NetworkPolicy (`scripts/gen-networkpolicy.py`).

### 4.4 Keycloak (ns `identity`, cluster OpenStack) — realm `ztlab`

| Client | Giao thức | Ghi chú |
|---|---|---|
| `crapi-bff` | OIDC, public | đăng nhập thường (PKCE) |
| `crapi-bff-stepup` | OIDC, public | flow step-up (OTP → `acr=high`) |
| `siem-backend` | OIDC, confidential | dịch vụ SOC/SIEM |
| `aws-console-sso` | **SAML** | federation vào AWS IAM (`aws_iam_saml_provider.keycloak`, role `ztlab_sso_admin`) |

Realm role: `crapi-user`, `crapi-mechanic`, `crapi-admin`, `soc-analyst`. User federation LDAP → `ldap://openldap.identity-directory.svc.cluster.local:389`, `usersDn = ou=people,dc=ztlab,dc=local`. Mapping role → vai trò crAPI trong BFF: admin→`admin`, mechanic→`mechanic`, còn lại→`user`.

### 4.5 Gatekeeper `[repo]`+`[live]`

Constraint: `ZTLabRequireNonRoot` (`crapi-require-nonroot`, `selfbuilt-require-nonroot-deny`), `ZTLabRequireImagePolicy` (`crapi-require-image-policy`).

### 4.6 NetworkPolicy `[live]`

AWS: `aws-crapi-allow-baseline` (toàn ns) + `aws-pod-{bff,crapi-community,crapi-web,crapi-workshop,mongodb,opa,redis,waf}`.
OpenStack: `os-crapi-allow-baseline`, `os-pod-{crapi-identity,opa,postgresdb}`, `os-pod-keycloak` (ns identity).
Baseline ingress AWS cho phép: kube-system→8080/15006 (Traefik cũ), istio-system→8080/15006 (edge mới), monitoring→8080/15006/8181 (scrape), spire→8181 (healthcheck). Egress: DNS, ns crapi nội bộ, plg-stack:3100, istio-system:15012.

---

## 5. Ma trận giao tiếp (edge list, dùng để vẽ sơ đồ phụ thuộc)

Nguồn: `policy/service-graph-crapi.yaml`. `L7` = qua OPA ACL (method+path), `L4` = chỉ cổng. `X` = xuyên cloud.

| # | Từ | Đến | Cổng | Lớp | Path/ghi chú |
|---|---|---|---|---|---|
| 1 | Client (thiết bị có cert) | aws/istio-ingressgateway | 8443 | TLS mutual | cert ký bởi Device CA |
| 2 | aws/edge-gateway | aws/waf | 8080 | L7 | mọi method, path `/` |
| 3 | aws/waf | aws/bff | 8080 | L7 | mọi method |
| 4 | aws/bff | aws/crapi-web | 80 | L7 | GET `/`, `/static`, `/images`, `/index.html`, `/favicon` |
| 5 | aws/bff | aws/crapi-community | 8087 | L7 | GET/POST `/community/api` |
| 6 | aws/bff | aws/crapi-workshop | 8000 | L7 | GET/POST/PUT `/workshop/api` |
| 7 | aws/bff | **X** os/crapi-identity | 30090 | L7 | GET/POST/PUT/DELETE `/identity/api`, GET `/identity/health_check` |
| 8 | aws/bff | **X** os/keycloak | 30091 | L7 | GET `/realms /resources /js`, POST `/realms` (proxy `/kc/*`) |
| 9 | aws/crapi-community | **X** os/crapi-identity | 30090 | L7 | POST `/identity/api/auth/verify`, GET health |
| 10 | aws/crapi-workshop | **X** os/crapi-identity | 30090 | L7 | idem |
| 11 | aws/crapi-community | aws/mongodb | 27017 | L4 | – |
| 12 | aws/crapi-workshop | aws/mongodb | 27017 | L4 | – |
| 13 | aws/bff | aws/redis | 6379 | L4 | session (password trong secret `redis-auth`) |
| 14 | aws/crapi-community | **X** os/postgresdb | 30432 | L4 | NodePort, plaintext (DR DISABLE) |
| 15 | aws/crapi-workshop | **X** os/postgresdb | 30432 | L4 | idem |
| 16 | os/crapi-identity | os/postgresdb | 5432 | L4 | – |
| 17 | os/crapi-identity | os/mailhog | 1025 | – | `MAILHOG_HOST=mailhog` `[live]` (service-graph còn khai báo cạnh tới aws/mailhog:31025 `[repo]`, chưa thấy NodePort này trên AWS `[live]`) |
| 18 | os/crapi-seed | os/crapi-identity | 8080 | L7 | job seed 1 lần |
| 19 | aws/{bff,waf,crapi-web,community,workshop} | aws/opa | 9191, 8181 | ext_authz gRPC | Envoy sidecar gọi OPA mỗi request |
| 20 | os/{crapi-identity,keycloak} | os/opa | 9191, 8181 | ext_authz | – |
| 21 | aws/opa | **X** os/keycloak | 30091 | L7 | GET `/realms` (JWKS/OIDC discovery qua `http.send`) |
| 22 | aws/opa-jwks-fetcher | **X** os/keycloak | 30091 | L7 | cron 5 phút → ConfigMap `opa-jwks-data` |
| 23 | os/kc-admin-setup | os/keycloak | 8080 | L7 | Admin API bootstrap (pod tạm) |
| 24 | os/keycloak | os/openldap | 389 | LDAP | user federation, ns không mesh |
| 25 | os/keycloak | os/keycloak-db | 5432 | – | – |
| 26 | aws/bff | aws/loki | 3100 | HTTP | audit log |
| 27 | aws/prometheus | aws/{waf,bff,… :8080,15020} | – | scrape | `monitoring→crapi` |

Đường vật lý của cạnh **X**: pod AWS → Service selector-less → Endpoints `192.168.101.11:<nodePort>` → route theo node AWS tới `aws_gateway` → WireGuard `wg0` (10.200.0.1 ↔ 10.200.0.2) → `os-gateway` (SNAT) → `os-k3s-master:<nodePort>` → pod đích. Lưu ý: Istio sidecar ở pod đích vẫn đòi SPIFFE đúng nhờ `DestinationRule.subjectAltNames`.

---

## 6. Các luồng nghiệp vụ

### 6.1 Luồng người dùng (đăng nhập + gọi API)

```mermaid
sequenceDiagram
    autonumber
    participant U as User (browser + client cert)
    participant GW as aws/istio-ingressgateway :8443
    participant WAF as aws/waf :8080
    participant BFF as aws/bff :8080
    participant OPA as aws/opa :9191
    participant KC as os/keycloak :30091 (via WG)
    participant ID as os/crapi-identity :30090 (via WG)
    participant R as aws/redis
    participant L as aws/loki

    U->>GW: HTTPS mTLS (cert Device CA) Host=crapi.ztlab.local
    GW->>WAF: HTTP + header cert thiết bị (Istio mTLS, SPIFFE edge-gateway)
    WAF->>OPA: ext_authz (sidecar) → allow/deny
    WAF->>BFF: proxy_pass (OWASP CRS lọc)
    U->>BFF: GET /login → /auth/start
    BFF-->>U: 302 tới Keycloak (qua /kc/* proxy)
    U->>KC: đăng nhập (user LDAP hoặc local) [OIDC code+PKCE]
    KC-->>BFF: /auth/callback?code=…
    BFF->>KC: đổi token (access JWT, realm_access.roles)
    BFF->>R: lưu session
    BFF-->>U: cookie session
    U->>BFF: GET/POST /identity/api/... | /community/api/... | /workshop/api/...
    BFF->>OPA: ext_authz: valid_jwt ∧ ACL(SPIFFE) ∧ RBAC ∧ device ∧ step-up
    alt hành động nhạy cảm & acr≠high
        BFF-->>U: yêu cầu step-up (/auth/start-stepup, OTP, client crapi-bff-stepup)
    end
    BFF->>ID: /identity/api/... (mTLS, SAN pin)
    ID-->>BFF: kết quả
    BFF->>L: audit log
    BFF-->>U: response
```

Với `/community/api` và `/workshop/api`: BFF → service AWS; service đó gọi `crapi-identity` `/auth/verify` (X) và `postgresdb:30432` (X) / `mongodb:27017`.

### 6.2 Luồng quản trị (admin/SOC)

Máy quản trị → SSH bastion `13.229.180.41` → `aws_k3s_master`; hoặc `scripts/k8s-tunnel.sh` mở kubeconfig qua SSH tunnel. UI qua `scripts/open-admin-uis.sh` (`kubectl port-forward`, daemon tự restart):

| Local port | Đích | Cluster/ns/svc → port |
|---|---|---|
| 8180 | Keycloak admin | os / identity / keycloak → 8080 |
| 18444 | crAPI qua Gateway mTLS | aws / istio-system / istio-ingressgateway → 8443 |
| 18081 | crAPI WAF (debug, **bỏ qua Gateway/mTLS/OPA**) | aws / crapi / waf → 8080 |
| 18083 | BFF (debug) | aws / crapi / bff → 8080 |
| 3000 | Grafana | aws / plg-stack / grafana → 3000 |
| 13100 | Loki | aws / plg-stack / loki → 3100 |
| 8091 | Incident Analyzer | aws / plg-stack / incident-analyzer → 8080 |
| 9090 | Prometheus | aws / monitoring / prometheus → 9090 |
| 8025 | MailHog crAPI | os / crapi / mailhog → 8025 |
| 8026 | MailHog SOC | aws / plg-stack / mailhog → 8025 |

Các luồng quản trị khác:

- **Triển khai**: `scripts/deploy-all.sh` (Terraform AWS → Terraform OpenStack → Ansible baseline/wireguard/k3s/promtail → `k8s-tunnel` → `deploy-app.sh` → `deploy-security-stack.sh`).
- **Cấp/thu hồi cert thiết bị**: `issue-device-cert.sh` / `revoke-device-cert.sh` (Device CA lưu Vault; danh sách thu hồi ConfigMap `device-revocation-list`).
- **SPIRE entries**: `ensure-spire-entries.sh`.
- **Quản trị AWS bằng SSO**: người dùng Keycloak → SAML client `aws-console-sso` → IAM role `ztlab_sso_admin` (ReadOnly).
- **Sao lưu**: `backup-databases.sh`, `backup-spire-datastore.sh` (+ restore).
- **Giám sát hạ tầng OpenStack**: Horizon/CLI trên host AIO qua VIP `172.16.99.250`.

### 6.3 Luồng danh tính workload (SPIRE → mTLS)

```mermaid
sequenceDiagram
    participant Pod as Pod + istio-proxy
    participant SA as spire-agent (DaemonSet, node)
    participant SS as spire-server (NodePort 30900→8081)
    participant CA as Root CA (spire-upstream-ca)
    SA->>SS: node attestation (join/k8s) → node SVID
    SS->>CA: ký (upstream disk CA)
    Pod->>SA: Workload API (socket) – selector ns+SA
    SA-->>Pod: X.509-SVID spiffe://ztlab.local/<cloud>/<workload>
    Pod->>Pod: mTLS tới peer, kiểm SAN theo DestinationRule
    Note over Pod: SVID gắn vào source.principal → OPA dùng cho ACL
```

### 6.4 Luồng giám sát / phát hiện / phản ứng

```mermaid
flowchart LR
    subgraph OS[ctx-openstack]
      P_os[promtail ×3]
      PA_os[posture-agent cron 2m]
      HC_os[security-healthcheck cron 1m]
    end
    subgraph AWS[ctx-aws]
      P_aws[promtail ×3]
      PA_aws[posture-agent cron 2m]
      HC_aws[security-healthcheck cron 1m]
      LOKI[(Loki :3100 / NodePort 31000)]
      GRAF[Grafana :3000\nalert rules]
      IA[incident-analyzer :8080]
      MH[MailHog SOC :1025]
      PROM[Prometheus :9090]
    end
    P_os -- "HTTP push qua WireGuard → 10.10.1.10:31000" --> LOKI
    PA_os -- push --> LOKI
    HC_os -- push --> LOKI
    P_aws -- "loki.plg-stack:3100" --> LOKI
    PA_aws --> LOKI
    HC_aws --> LOKI
    GRAF -- LogQL --> LOKI
    GRAF -- "webhook POST /grafana-webhook" --> IA
    IA -- "query ±5 phút" --> LOKI
    IA -- "SMTP 1025 (email bằng chứng)" --> MH
    GRAF -- "email SMTP" --> MH
    PROM -- scrape --> LOKI
    PROM -- "scrape :15020/:8080" --> APP[crapi workloads]
```

- Nhãn log: `cloud` (aws|openstack), `namespace`, `pod`, `container`, `app`, `node`; job `envoy-access-k8s` đọc access log Envoy JSON (có `svid`, `response_code`, `upstream`).
- Grafana alert rule `[live]`: `access-denied-opa-crapi`, `bfla-crapi-admin-endpoint`, `brute-force-crapi-identity`, `large-response`, `lateral-movement-crapi`, `privilege-escalation-container`, `mesh-integrity-svid-missing`, `log-pipeline-openstack-silent`, `incident-analyzer-health-alert`. Contact point: `ztlab-incident-analyzer-webhook`, `ztlab-admin-email`, `ztlab-infra-email`.
- incident-analyzer API: `GET /health`, `POST /grafana-webhook`, `POST /alerts`, `GET /evidence`, `GET /evidence/{id}`, `POST /evidence/{id}/risk-score`, `GET /metrics`. Evidence ghi `/data/evidence.jsonl` (PVC 1Gi).
- posture-agent: đọc pod trong ns `crapi`, ghi `{"event":"posture_check",workload,image,compliant,reasons}` vào Loki; security-healthcheck: đếm spire-agent/node, gọi OPA `:8181`, push Loki.

### 6.5 Luồng cấu hình/chính sách (control plane)

```mermaid
flowchart LR
    SG[policy/service-graph-crapi.yaml\nNguồn sự thật] -->|gen-rego-acl.py| REGO[opa/crapi-policies/service_acl.rego\nConfigMap opa-policies-crapi]
    SG -->|gen-networkpolicy.py| NP[NetworkPolicy aws-*/os-*]
    SG -->|gen-spire-entries.py| SE[spire-entries.generated.sh → SPIRE]
    REGO --> OPA[OPA ×3 mỗi cluster\n--watch /policies]
    KC[Keycloak JWKS] -->|opa-jwks-fetcher cron 5m| JW[ConfigMap opa-jwks-data] --> OPA
    ISTIOD[istiod] -->|xDS| ENVOY[sidecars + ingressgateway]
    ENVOY -->|ext_authz gRPC 9191| OPA
    GK[Gatekeeper] -->|admission| K8S[kube-apiserver]
```

---

## 7. Bảng cổng tổng hợp (để vẽ sơ đồ mạng)

| Cổng | Giao thức | Thành phần | Phạm vi |
|---|---|---|---|
| 22 | TCP | SSH (bastion, gateway, node) | admin_ip / bastion |
| 51820 | UDP | WireGuard | internet ↔ AWS gateway; OS gateway → AWS |
| 6443 | TCP | k3s API | trong subnet private (tunnel 6444/6445 ở deployer) |
| 8472 | UDP | flannel VXLAN | giữa node cùng cluster |
| 10250 | TCP | kubelet | giữa node |
| 8081 / 30900 | TCP | SPIRE server (hostNetwork / NodePort) | agent → server |
| 15010/15012/15014/15017 | TCP | istiod xDS/CA/monitor/webhook | trong mesh |
| 15006/15001/15020/15090 | TCP | Envoy sidecar inbound/outbound/health/metrics | pod |
| 8443 | TCP | Istio ingressgateway (mTLS thiết bị) | edge |
| 8080 | TCP | waf, bff, crapi-identity, keycloak, incident-analyzer | nội bộ |
| 80 / 8087 / 8000 | TCP | crapi-web / community / workshop | nội bộ AWS |
| 8181 / 9191 | TCP | OPA REST / gRPC ext_authz | nội bộ mỗi cluster |
| 27017 / 6379 | TCP | MongoDB / Redis | AWS |
| 5432 / 30432 | TCP | Postgres (pod / NodePort) | OpenStack |
| 389 | TCP | OpenLDAP | OpenStack |
| 30090 / 30091 | TCP | NodePort crapi-identity / keycloak | AWS → OS qua WG |
| 3100 / 31000 | TCP | Loki (svc / NodePort) | OS → AWS qua WG |
| 3000 / 9090 / 8200 | TCP | Grafana / Prometheus / Vault | AWS |
| 1025 / 8025 | TCP | MailHog SMTP / UI | mỗi cluster |
| 80 / 443 (30892/32189, 31964/30358) | TCP | Traefik | mỗi cluster |

---

## 8. Sơ đồ tổng quan (copy vào Mermaid/draw.io)

```mermaid
flowchart TB
    User[(User + client cert)]:::ext
    Admin[(Admin / SOC)]:::ext

    subgraph AWSVPC["AWS VPC 10.10.0.0/16 (ap-southeast-1)"]
      BAS[bastion 10.10.4.10]
      AGW[aws_gateway 10.10.0.x\nWG 10.200.0.1]
      subgraph K3A["k3s ctx-aws (3 node 10.10.1.10-12)"]
        subgraph nsIstioA[istio-system]
          IGW[istio-ingressgateway :8443]
          ISD[istiod]
        end
        subgraph nsCrapiA[crapi]
          WAF[waf :8080]
          BFF[bff :8080]
          WEB[crapi-web :80]
          COM[crapi-community :8087]
          WRK[crapi-workshop :8000]
          OPAa[opa ×3 :9191/:8181]
          MONGO[(mongodb)]
          REDIS[(redis)]
        end
        subgraph nsSpA[spire]
          SSa[spire-server 30900]
          SAa[spire-agent ×3]
        end
        VAULT[(vault :8200)]
        subgraph nsPLG[plg-stack]
          LOKI[(loki 3100/31000)]
          GRAF[grafana]
          IA[incident-analyzer]
          MHs[mailhog SOC]
        end
        PROM[prometheus]
        GKa[gatekeeper]
      end
    end

    subgraph OSAIO["OpenStack Epoxy AIO (Kolla 2025.1)"]
      OGW[os-gateway\nfip 172.10.10.120\nWG 10.200.0.2]
      subgraph K3O["k3s ctx-openstack (3 node 192.168.101.11-13)"]
        subgraph nsIdent[identity]
          KC[keycloak :8080 / NP 30091]
          KCDB[(keycloak-db)]
        end
        subgraph nsDir[identity-directory]
          LDAP[openldap :389]
        end
        subgraph nsCrapiO[crapi]
          IDN[crapi-identity :8080 / NP 30090]
          PG[(postgresdb / NP 30432)]
          OPAo[opa ×3]
          MHo[mailhog]
        end
        subgraph nsSpO[spire]
          SSo[spire-server 30900]
          SAo[spire-agent ×3]
        end
        PRO[promtail ×3]
      end
    end

    User -->|HTTPS mTLS 8443| IGW --> WAF --> BFF
    BFF --> WEB
    BFF --> COM
    BFF --> WRK
    BFF --> REDIS
    COM --> MONGO
    WRK --> MONGO
    BFF -. ext_authz .-> OPAa
    AGW <== "WireGuard UDP 51820" ==> OGW
    BFF == "30090/30091 via WG" ==> IDN
    BFF == "OIDC via /kc" ==> KC
    COM == "30090 verify, 30432 DB" ==> IDN
    WRK == "30090, 30432" ==> PG
    IDN --> PG
    KC --> KCDB
    KC --> LDAP
    IDN -. ext_authz .-> OPAo
    PRO == "push 31000 via WG" ==> LOKI
    GRAF --> LOKI
    GRAF -->|webhook| IA --> LOKI
    IA --> MHs
    PROM --> BFF
    SAa --> SSa
    SAo --> SSo
    Admin -->|SSH| BAS -->|SSH| K3A
    Admin -->|kubectl port-forward| nsPLG
    classDef ext fill:#fde,stroke:#c36
```

---

## 9. Điểm cần lưu ý khi vẽ / đối chiếu

1. **Pod CIDR trùng nhau** (`10.42.0.0/16`) giữa hai cluster → không vẽ đường pod-to-pod trực tiếp xuyên cloud; mọi cạnh X đi qua **NodePort + SNAT**.
2. **Không có LB công khai cho ứng dụng**. Traefik `LoadBalancer` chỉ là svclb trên IP node; người dùng vào qua port-forward (lab). Đường "thật" của người dùng là Istio ingressgateway :8443 (mTLS thiết bị).
3. **Keycloak chỉ ở OpenStack**, **Vault/Loki/Grafana/Prometheus chỉ ở AWS**. OPA ở cả hai, nhưng JWKS chỉ lấy ở AWS (cron `opa-jwks-fetcher`).
4. **Postgres duy nhất ở OpenStack**; Mongo/Redis ở AWS (dữ liệu tách theo cloud).
5. `openldap` nằm ns `identity-directory`, **không** vào mesh (kết nối plaintext LDAP 389).
6. Job cron `security-healthcheck` và `opa-jwks-fetcher` có pod `Error` cũ còn tồn tại (history); các lần chạy gần nhất `Completed` `[live]`.
7. Trạng thái tại thời điểm đo: AWS k3s 16 ngày tuổi (hạ tầng dùng lại), OpenStack k3s ~8 giờ tuổi (dựng mới). Pod crapi trên AWS khởi động lại ~4h trước do rollout SPIRE.
8. Các mục chưa kiểm chứng live (chỉ từ repo): SG chi tiết, chính sách Rego đầy đủ, cạnh `os/crapi-identity → aws/mailhog:31025`, Vault path cụ thể.
9. File dữ liệu thô khác: `docs/GENERATED-SERVICE-GRAPH.md` (bảng sinh tự động từ service-graph), `policy/service-graph-crapi.yaml` (nguồn gốc ACL), `k8s/**` (manifest), `terraform/**`, `ansible/**`.
