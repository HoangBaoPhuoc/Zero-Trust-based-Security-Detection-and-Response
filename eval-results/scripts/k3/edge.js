// runs on aws_security (10.10.1.20, outside both clusters); open model
import http from 'k6/http';
const S = JSON.parse(open('./sess.json')), R = +__ENV.RATE, W = +(__ENV.WARM || 30), M = +(__ENV.SECS || 60), P = __ENV.PATHS.split(',');
export const options = { discardResponseBodies: true, insecureSkipTLSVerify: true, noCookiesReset: true, hosts: { 'crapi.ztlab.local': __ENV.NODE }, summaryTrendStats: ['count','med','p(95)','p(99)','max','avg'],
  tlsAuth: [{ domains: ['crapi.ztlab.local'], cert: open('./c.crt'), key: open('./c.key') }],
  scenarios: { warm: { executor: 'constant-arrival-rate', rate: R, timeUnit: '1s', duration: `${W}s`, preAllocatedVUs: Math.min(300, Math.max(20, R)), maxVUs: 500, tags: { phase: 'warm' } },
               main: { executor: 'constant-arrival-rate', rate: R, timeUnit: '1s', duration: `${M}s`, startTime: `${W}s`, preAllocatedVUs: Math.min(300, Math.max(20, R)), maxVUs: 500, tags: { phase: 'main' } } },
  thresholds: { 'http_req_duration{phase:main}': ['max>=0'], 'http_reqs{phase:main}': ['count>=0'], 'dropped_iterations{phase:main}': ['count>=0'], 'http_req_failed{phase:main}': ['rate>=0'],
    'http_req_failed': [{ threshold: 'rate<0.05', abortOnFail: true, delayAbortEval: '30s' }], 'http_req_duration': [{ threshold: 'p(99)<5000', abortOnFail: true, delayAbortEval: '30s' }] } };
for (const c of ['200','401','403','429','500','502','503','504','0']) options.thresholds[`http_reqs{phase:main,status:${c}}`] = ['count>=0'];
export default function () { const i = __ITER + __VU; http.get(`https://crapi.ztlab.local:${__ENV.PORT}${P[i % P.length]}`, { headers: { Cookie: S[i % S.length], 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) Chrome/122.0' }, tags: { name: 'edge' } }); }
export function handleSummary(d) { const g = k => (d.metrics[k] || {}).values || {}, st = {};
  for (const k in d.metrics) { const m = k.match(/phase:main,status:(\d+)/); if (m && d.metrics[k].values.count) st[m[1]] = d.metrics[k].values.count; }
  const ab = Object.entries(d.metrics).filter(([k, v]) => ['http_req_failed','http_req_duration'].includes(k) && Object.values(v.thresholds || {}).some(t => !t.ok)).map(([k]) => k);
  return { stdout: 'RESULT ' + JSON.stringify({ dur: g('http_req_duration{phase:main}'), reqs: g('http_reqs{phase:main}'), dropped: g('dropped_iterations{phase:main}'), failed: g('http_req_failed{phase:main}'), status: st, aborted: ab, ms: d.state.testRunDurationMs }) + '\n' }; }
