import http from 'k6/http'; import { check } from 'k6';
const R = +__ENV.RATE, W = +(__ENV.WARM || 30), M = +__ENV.SECS;
export const options = { discardResponseBodies: true, summaryTrendStats: ['count','med','p(95)','p(99)','max','avg'],
  scenarios: { warm: { executor: 'constant-arrival-rate', rate: R, timeUnit: '1s', duration: `${W}s`, preAllocatedVUs: 40, maxVUs: 200, tags: { phase: 'warm' } },
               main: { executor: 'constant-arrival-rate', rate: R, timeUnit: '1s', duration: `${M}s`, startTime: `${W}s`, preAllocatedVUs: 40, maxVUs: 200, tags: { phase: 'main' } } },
  thresholds: { 'http_req_duration{phase:main}': ['max>=0'], 'http_reqs{phase:main}': ['count>=0'], 'dropped_iterations{phase:main}': ['count>=0'], 'http_req_failed{phase:main}': ['rate>=0'] } };
export default function () { check(http.get(__ENV.URL), { ok: r => r.status === 200 }); }
export function handleSummary(d) { const g = k => (d.metrics[k] || {}).values || {}; return { stdout: 'RESULT ' + JSON.stringify({ dur: g('http_req_duration{phase:main}'), reqs: g('http_reqs{phase:main}'), dropped: g('dropped_iterations{phase:main}'), failed: g('http_req_failed{phase:main}') }) + '\n' }; }
