#!/usr/bin/env python3
"""Daemon giữ kết nối mTLS tới BFF cho crapi_call (CRAPI_KEEPALIVE=1).

Vì sao: mỗi `curl` là một tiến trình mới nên mỗi request tốn ~1,1 s bắt tay mTLS
(đo 2026-10-27: request đầu 1,6 s, các request sau trên cùng kết nối ~0,47 s).
Khoảng cách giữa request của burst vì vậy luôn >1 s và nghiệm thu nhịp độ
(tests/phaseb_pace_accept.py, burst median < 1,0 s) trượt. Daemon này giữ kết nối,
chỉ đổi cách gửi request — path, method, cookie, cert đều như curl.

Giao thức (qua 2 FIFO trong thư mục $1): một dòng JSON vào `in`, một dòng mã HTTP ra `out`.
Tự thoát khi tiến trình cha ($2) chết hoặc rảnh quá IDLE_MAX. slow_drip nghỉ tới ~22 phút giữa
hai request (DURATION_MIN*60/N, jitter ±50%) nên IDLE_MAX phải lớn hơn thế, nếu không daemon
thoát giữa chừng và request kế treo vĩnh viễn trên FIFO (lỗi 2026-10-28: 1 lượt chạy 6 giờ).
"""
import base64, http.client, json, os, socket, ssl, sys, time

D, PPID = sys.argv[1], int(sys.argv[2])
IDLE_MAX = float(os.environ.get("CRAPI_KA_IDLE_MAX", 7200))
_conns = {}   # (cacert, cert, key, host, port) → HTTPSConnection


class _Conn(http.client.HTTPSConnection):
    """Kết nối tới `ip` nhưng giữ SNI/Host = tên miền (tương đương curl --resolve)."""
    def __init__(self, host, port, ip, ctx, timeout):
        super().__init__(host, port, context=ctx, timeout=timeout)
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _cookie_header(jar):
    out = []
    try:
        for ln in open(jar, encoding="utf-8"):
            ln = ln.rstrip("\n")
            if ln.startswith("#HttpOnly_"):
                ln = ln[len("#HttpOnly_"):]
            elif ln.startswith("#") or not ln.strip():
                continue
            f = ln.split("\t")
            if len(f) >= 7:
                out.append(f"{f[5]}={f[6]}")
    except OSError:
        pass
    return "; ".join(out)


def _get_conn(tls):
    cacert, cert, key, resolve = tls["cacert"], tls["cert"], tls["key"], tls["resolve"]
    host, port, ip = resolve.split(":")
    k = (cacert, cert, key, host, port)
    if k not in _conns:
        ctx = ssl.create_default_context(cafile=cacert)
        ctx.load_cert_chain(cert, key)
        _conns[k] = _Conn(host, int(port), ip, ctx, 25)
    return k, _conns[k]


def _do(req):
    k, c = _get_conn(req["tls"])
    hdr = {"User-Agent": req["ua"]}
    ck = _cookie_header(req["jar"])
    if ck:
        hdr["Cookie"] = ck
    body = None
    if req.get("data"):
        hdr["Content-Type"] = "application/json"
        body = req["data"].encode()
    c.request(req["method"], req["path"], body=body, headers=hdr)
    r = c.getresponse()
    data = r.read()
    if r.getheader("Connection", "").lower() == "close":
        c.close()
    return r.status, data


def handle(req):
    for attempt in (0, 1):   # kết nối cũ bị server đóng → mở lại 1 lần
        try:
            return _do(req)
        except Exception:
            k, c = _get_conn(req["tls"])
            try:
                c.close()
            except Exception:
                pass
            _conns.pop(k, None)
    return 0, b""   # curl cũng in 000 khi lỗi


def _reply(msg):
    """Mở `out` ghi chỉ khi client đã mở đọc (O_NONBLOCK → ENXIO nếu chưa); bỏ cuộc sau 45 s."""
    end = time.time() + 45
    while time.time() < end:
        try:
            fd = os.open(f"{D}/out", os.O_WRONLY | os.O_NONBLOCK)
        except OSError:
            time.sleep(0.02)
            continue
        try:
            os.write(fd, msg.encode())
        finally:
            os.close(fd)
        return


def main():
    last = time.time()
    fin = os.open(f"{D}/in", os.O_RDONLY | os.O_NONBLOCK)
    buf = b""
    open(f"{D}/ready", "w").close()
    while True:
        try:
            os.kill(PPID, 0)
        except OSError:
            return
        if time.time() - last > IDLE_MAX:
            return
        try:
            chunk = os.read(fin, 65536)
        except BlockingIOError:
            chunk = None
        if not chunk:
            time.sleep(0.01)
            continue
        last = time.time()
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            req = json.loads(line)
            code, data = handle(req)
            # body=true → "<code> <base64 body>" (body có thể chứa xuống dòng)
            _reply(f"{code:03d} {base64.b64encode(data).decode()}\n" if req.get("body") else f"{code:03d}\n")


if __name__ == "__main__":
    main()
