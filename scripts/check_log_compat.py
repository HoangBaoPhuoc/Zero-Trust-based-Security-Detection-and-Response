#!/usr/bin/env python3
"""So log của request ĐƯỢC PHÉP trước và sau khi sửa hạ tầng: bộ trích đặc trưng có còn nhìn thấy đúng thứ nó cần không.

  python3 scripts/check_log_compat.py --before <T0> <T1> --after <T2> <T3> [--loki http://localhost:13100]
  python3 scripts/check_log_compat.py --before-file a.jsonl --after-file b.jsonl     (mỗi dòng là một decision log của OPA)

Đạt khi: (1) mọi trường của input có trước đây vẫn còn; (2) tập hop nguồn -> đích của request được phép không mất hop nào và
không có hop mới; (3) tỉ lệ gán được người dùng không giảm quá 1 điểm phần trăm; (4) không còn chữ ký token trong log;
(5) lưu lượng hợp lệ không có từ chối mới. Trường mới được phép: result.deny_reason, result.headers, result.user_gate.
"""
import argparse
import collections
import json
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parent.parent / p) for p in ("ml", "tests")]
import features_v2 as fv  # noqa: E402

PAGE = 800  # Loki tra toi da 4 MB moi lan (grpc_server_max_send_msg_size); 5000 dong decision log khoang 19 MB
USER_REASONS = {"step_up_required", "insufficient_role", "device_posture", "suspicious_device"}
SIGNED = re.compile(r"eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{40,}")


def from_loki(url, t0, t1):
    start, end = int(float(t0) * 1e9), int(float(t1) * 1e9)
    while start < end:
        qs = urllib.parse.urlencode({"query": '{job="opa-decisions"} |= "decision_id"', "start": start, "end": end, "limit": PAGE, "direction": "forward"})
        streams = json.load(urllib.request.urlopen(f"{url}/loki/api/v1/query_range?{qs}", timeout=60))["data"]["result"]
        rows = sorted((int(ts), line) for s in streams for ts, line in s["values"])
        yield from (line for _, line in rows)
        if len(rows) < PAGE:
            return
        start = rows[-1][0] + 1


def keys(o, p=""):
    if isinstance(o, dict):
        for k, v in o.items():
            yield from keys(v, f"{p}.{k}")
    else:
        yield p


def profile(lines):
    r = {"n": 0, "allowed": 0, "user": 0, "signed": 0, "fields": collections.Counter(), "hops": collections.Counter(), "denied": collections.Counter()}
    for line in lines:
        try:
            b = json.loads(line)
            a = b["input"]["attributes"]
        except Exception:
            continue
        res = b.get("result")
        ok = res.get("allowed") if isinstance(res, dict) else res
        http = a.get("request", {}).get("http", {})
        hop = (a.get("source", {}).get("principal", ""), a.get("destination", {}).get("principal", ""))
        r["n"] += 1
        r["signed"] += bool(SIGNED.search(line))
        if ok is not True:
            r["denied"][(*hop, res.get("deny_reason", "?") if isinstance(res, dict) else "?")] += 1
            continue
        r["allowed"] += 1
        r["hops"][hop] += 1
        r["fields"].update({re.sub(r"\.headers\..*", lambda m: m.group(0).lower(), k) for k in keys(b["input"], "input")})
        h = http.get("headers", {})
        r["user"] += bool(fv.jwt_user(h.get("x-access-token", "")) or fv.jwt_user(h.get("authorization", "")) or fv.gate._decode_sid(h.get("cookie", "")))
    return r


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--before", nargs=2); p.add_argument("--after", nargs=2); p.add_argument("--loki", default="http://localhost:13100")
    p.add_argument("--before-file"); p.add_argument("--after-file")
    x = p.parse_args()
    a = profile(open(x.before_file) if x.before_file else from_loki(x.loki, *x.before))
    b = profile(open(x.after_file) if x.after_file else from_loki(x.loki, *x.after))
    if min(a["allowed"], b["allowed"]) < 500:
        print(f"CHUA DU DU LIEU: truoc {a['allowed']}, sau {b['allowed']} request duoc phep (can >= 500 moi ben)"); return 2
    # Chỉ xét trường/hop đủ phổ biến ở bên trước để biến động lưu lượng không thành lỗi giả
    lost = [k for k, c in a["fields"].items() if c / a["allowed"] >= 0.02 and k not in b["fields"]]
    lost_hop = [h for h, c in a["hops"].items() if c / a["allowed"] >= 0.01 and h not in b["hops"]]
    new_hop = [h for h in b["hops"] if h not in a["hops"]]
    ua, ub = 100 * a["user"] / a["allowed"], 100 * b["user"] / b["allowed"]
    # Từ chối do điều kiện của NGƯỜI DÙNG ở hop bff -> dịch vụ trước đây BFF chặn nên OPA không ghi; nay có là đúng thiết kế.
    # Mọi lý do khác phải không tăng so với trước, tính theo tỉ lệ trên 1.000 request được phép của từng hop.
    moved = {k: v for k, v in b["denied"].items() if k[0].endswith("/aws/bff") and k[2] in USER_REASONS}
    before = collections.Counter()
    for (src, dst, _), v in a["denied"].items():
        before[(src, dst)] += v
    after = collections.Counter()
    for k, v in b["denied"].items():
        if k not in moved:
            after[k[:2]] += v
    new_deny = {h: f"{before[h]} -> {v}" for h, v in after.items() if 1000 * v / b["allowed"] > 1.5 * 1000 * before[h] / a["allowed"] + 0.5}
    checks = [("truong bi mat", not lost, lost), ("hop bi mat", not lost_hop, lost_hop), ("hop moi", not new_hop, new_hop),
              ("gan nguoi dung", ub >= ua - 1, f"{ua:.1f}% -> {ub:.1f}%"), ("chu ky token trong log", b["signed"] == 0, f"{a['signed']} -> {b['signed']} dong"),
              ("tu choi moi", not new_deny, new_deny)]
    print(f"truoc: {a['n']} quyet dinh, {a['allowed']} duoc phep | sau: {b['n']}, {b['allowed']}")
    for name, ok, info in checks:
        print(f"[{'DAT ' if ok else 'HONG'}] {name}: {info}")
    print(f"[GHI ] tu choi chuyen tu BFF sang PDP (dung thiet ke): { {k[2] + ' -> ' + k[1].rsplit('/', 1)[-1]: v for k, v in moved.items()} }")
    return 0 if all(c[1] for c in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
