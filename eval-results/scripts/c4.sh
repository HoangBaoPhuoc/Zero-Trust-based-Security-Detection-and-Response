#!/usr/bin/env bash
# C4: plaintext from a sidecar-less pod to a STRICT service; control = same request from a pod with a sidecar.
set -u; cd "$(dirname "$0")/../.."; O=eval-results/evidence/C4; mkdir -p $O; K="kubectl --context ctx-aws -n crapi"; IMG=$($K get deploy bff -o jsonpath='{.spec.template.spec.containers[0].image}')
WS=$($K get pod -l app=crapi-workshop -o jsonpath='{.items[0].status.podIP}')
trap '$K delete networkpolicy eval-tmp-c4 --ignore-not-found; $K delete pod eval-tmp-c4 --ignore-not-found --now' EXIT
cat <<Y | $K apply -f -
apiVersion: v1
kind: Pod
metadata: {name: eval-tmp-c4, labels: {eval: "true", app: eval-tmp-c4}, annotations: {sidecar.istio.io/inject: "false"}}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  containers: [{name: c, image: $IMG, imagePullPolicy: IfNotPresent, command: ["python","-c","import time; time.sleep(3600)"], securityContext: {allowPrivilegeEscalation: false, runAsNonRoot: true, runAsUser: 1000, capabilities: {drop: [ALL]}, seccompProfile: {type: RuntimeDefault}}, resources: {requests: {cpu: 10m, memory: 32Mi}, limits: {cpu: 200m, memory: 128Mi}}}]
Y
$K wait --for=condition=Ready pod/eval-tmp-c4 --timeout=90s || { $K describe pod eval-tmp-c4 | tail -15; exit 1; }
cat > /tmp/ev_c4.py <<P
import http.client,time,collections
r=collections.Counter()
for i in range(20):
    t=time.time()
    try:
        c=http.client.HTTPConnection('crapi-workshop.crapi.svc.cluster.local',8000,timeout=5); c.request('GET','/workshop/api/shop/products'); x=c.getresponse(); k='HTTP %d'%x.status
    except Exception as e: k=type(e).__name__+': '+str(e)
    r[k]+=1
    if i<2: print('%s  %.0f ms'%(k,1000*(time.time()-t)))
print(dict(r))
P
{ echo "# 1) pod khong sidecar, NetworkPolicy nguyen trang"; $K exec -i eval-tmp-c4 -- python - < /tmp/ev_c4.py
cat <<Y | $K apply -f -
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: eval-tmp-c4, labels: {eval: "true"}}
spec: {podSelector: {matchLabels: {app: crapi-workshop}}, policyTypes: [Ingress], ingress: [{from: [{podSelector: {matchLabels: {app: eval-tmp-c4}}}], ports: [{port: 8000}]}]}
Y
sleep 8; echo "# 2) da mo NetworkPolicy tam cho dung pod nay"; $K exec -i eval-tmp-c4 -- python - < /tmp/ev_c4.py
echo "# 3) doi chung: cung yeu cau tu pod bff (co sidecar, mTLS)"; $K exec -i deploy/bff -c bff -- python - < /tmp/ev_c4.py; } 2>&1 | tee $O/raw.txt
sleep 8; WP=$($K get pod -l app=crapi-workshop -o name); PIP=$(grep -oE "source_ip\":\"10\.42\.[0-9.]+" /dev/null); $K logs $WP -c istio-proxy --since=90s > /tmp/ev_c4.log; echo "dong log sidecar workshop co response_flags=NR: $(grep -c "\"NR\"" /tmp/ev_c4.log)" | tee -a $O/raw.txt; echo "dong co svid bff + /workshop/api/shop/products 403: $(grep "aws/bff" /tmp/ev_c4.log | grep -c "\"response_code\":403")" | tee -a $O/raw.txt; grep "\"NR\"" /tmp/ev_c4.log | head -2 | tee $O/proxy-log.txt; rm -f /tmp/ev_c4.log
