#!/usr/bin/env python3
"""Giai đoạn C — Bước 5: dịch vụ CHẤM ĐIỂM RỦI RO (shadow mode).

Đề cương mục 6 Bước 5 + mục 7: "Mô hình được đóng gói thành dịch vụ chấm điểm
rủi ro chạy SONG SONG, KHÔNG chặn giao dịch. Chạy ở shadow mode để đo false
positive thực tế, sau đó phát cảnh báo kèm bằng chứng ... cho người vận hành."

Mỗi chu kỳ (mặc 60 s): kéo log `--window` giây gần nhất từ Loki → tính đặc trưng
bằng ĐÚNG `ml/features_v2.py` (giống hệt lúc huấn luyện) → nạp mô hình đã đóng
gói (`ml/model/bola_detector.joblib` do `evaluate.py --save-model` xuất) → chấm
điểm → ghi nhật ký shadow; cửa sổ vượt ngưỡng thì (tùy chọn) phát cảnh báo.

KHÔNG nằm trên đường xử lý đồng bộ của request (chỉ đọc log sau khi đã ghi), nên
không làm tăng độ trễ giao dịch — đúng ràng buộc đề cương.

  python3 ml/score.py selftest                     # kiểm phần chấm điểm (không cần Loki)
  python3 ml/score.py once  --loki http://localhost:13100
  python3 ml/score.py loop  --loki http://localhost:13100 --interval 60
  python3 ml/score.py loop  --post --incident-url http://localhost:8091   # phát cảnh báo thật

CHÚ Ý: phần kéo-log + tính đặc trưng CHỈ chạy được khi có Loki sống; hãy xác
thực bằng `once` trên VM trước khi bật `loop`. `--post` gọi `POST /alerts` của
incident-analyzer (tạo gói bằng chứng) rồi `POST /evidence/{id}/risk-score` (gắn điểm
của mô hình vào gói đó); chưa thử với incident-analyzer thật, chỉ thử với server giả. Mặc định là shadow (chỉ ghi, không phát).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import pickle
import tempfile
import time
import urllib.request
from datetime import datetime, timezone

import pandas as pd

import features_v2 as fv  # dùng lại loki_export (qua fv.gate), build_chunk, History, FEATURES_*
import evaluate as ev     # add_history_features: ĐÚNG hàm lúc huấn luyện tính đặc trưng lịch sử 30 phút/2 giờ/6 giờ

MODEL_DEFAULT = os.path.join(os.path.dirname(__file__), "model", "bola_detector.joblib")


def load_bundle(path: str) -> dict:
    import joblib
    if not os.path.exists(path):
        raise SystemExit(f"!! chưa có mô hình {path} — chạy evaluate.py --save-model trước")
    b = joblib.load(path)
    with open(path, "rb") as artifact:
        b["model_id"] = hashlib.file_digest(artifact, "sha256").hexdigest()
    for k in ("model", "feature_cols", "threshold"):
        if k not in b:
            raise SystemExit(f"!! artifact thiếu khoá '{k}' — mô hình đóng gói sai")
    return b


HIST_KEEP_SEC = 6 * 3600 + 600   # lịch sử hàng cửa sổ giữ lại: đủ cho nền 6 giờ của đặc trưng lịch sử


def _state_paths(state_dir: str) -> tuple[str, str]:
    return os.path.join(state_dir, "history.pkl"), os.path.join(state_dir, "rows.csv.gz")


def load_state(state_dir: str):
    """Trạng thái mang qua các chu kỳ: `History` (đối tượng/cặp gọi đã thấy — để n_obj_new, n_pair_new
    tính đúng như lúc huấn luyện, không phải lúc nào cũng "mới") và các hàng đặc trưng 6 giờ gần nhất
    (để tính đặc trưng lịch sử theo entity)."""
    hp, rp = _state_paths(state_dir)
    hist = pickle.load(open(hp, "rb")) if os.path.exists(hp) else fv.History()
    rows = pd.read_csv(rp) if os.path.exists(rp) else pd.DataFrame()
    return hist, rows


def save_state(state_dir: str, hist, rows: pd.DataFrame):
    os.makedirs(state_dir, exist_ok=True)
    hp, rp = _state_paths(state_dir)
    pickle.dump(hist, open(hp + ".tmp", "wb")); os.replace(hp + ".tmp", hp)
    rows.to_csv(rp + ".tmp", index=False, compression="gzip"); os.replace(rp + ".tmp", rp)


def _pull_rows(loki_url: str, t0: float, t1: float, window: int, step: int, hist) -> pd.DataFrame:
    """Kéo [t0-window, t1] từ Loki, tính đặc trưng, chỉ trả các cửa sổ ĐỦ DỮ LIỆU (window_end ≥ t0): cửa sổ
    kết thúc sớm hơn có phần đầu nằm ngoài khoảng kéo nên thiếu sự kiện, giữ lại sẽ làm lệch đặc trưng lịch sử."""
    with tempfile.TemporaryDirectory(prefix="score_") as tmp:
        chunk = os.path.join(tmp, "live"); os.makedirs(chunk)
        fv.gate.loki_export(loki_url, t0 - window, t1, chunk)
        out = os.path.join(tmp, "feat.csv.gz")
        fv.build_chunk(chunk, [], hist, out, window=window, step=step, users_only=False)
        with gzip.open(out, "rt") as fh:
            df = pd.read_csv(fh)
    return df[df["window_end"] >= t0] if not df.empty else df


def bootstrap(loki_url: str, hours: float, window: int, step: int, now: float, state_dir: str):
    """Dựng lịch sử `hours` giờ trước khi bật chấm điểm (mỗi lần kéo 1 giờ). Không có bước này, 6 giờ đầu
    đặc trưng lịch sử tính trên lịch sử ngắn hơn lúc huấn luyện (lệch phân phối)."""
    hist, rows = load_state(state_dir)
    t = now - hours * 3600
    parts = [rows] if len(rows) else []
    while t < now:
        t1 = min(t + 3600, now)
        parts.append(_pull_rows(loki_url, t, t1, window, step, hist))
        print(f"[score] bootstrap {datetime.fromtimestamp(t1).strftime('%m-%d %H:%M')}", flush=True)
        t = t1
    rows = pd.concat([p for p in parts if len(p)], ignore_index=True) if any(len(p) for p in parts) else rows
    if len(rows):
        rows = rows.drop_duplicates(["entity", "window_end"], keep="last")
        rows = rows[rows["window_end"] >= now - HIST_KEEP_SEC]
    save_state(state_dir, hist, rows)


def featurize_recent(loki_url: str, window: int, step: int, now: float, margin: int = 60,
                     state_dir: str | None = None) -> pd.DataFrame:
    """Kéo log gần nhất từ Loki, tính đặc trưng (cùng `features_v2`), ghép với 6 giờ lịch sử đã lưu rồi tính
    đặc trưng lịch sử theo entity bằng `evaluate.add_history_features`. Trả cửa sổ MỚI NHẤT mỗi entity.
    Gán nhãn trống (runs=[]) vì chấm điểm không cần nhãn."""
    state_dir = state_dir or os.path.join("results/c4/shadow", "state")
    hist, rows = load_state(state_dir)
    new = _pull_rows(loki_url, now - margin, now, window, step, hist)
    if new.empty:
        save_state(state_dir, hist, rows)
        return new
    rows = pd.concat([rows, new], ignore_index=True) if len(rows) else new
    rows = rows.drop_duplicates(["entity", "window_end"], keep="last")
    rows = rows[rows["window_end"] >= now - HIST_KEEP_SEC].reset_index(drop=True)
    save_state(state_dir, hist, rows)
    full = ev.add_history_features(rows) if ev.USE_HIST else rows
    span_h = (rows["window_end"].max() - rows["window_end"].min()) / 3600
    if ev.USE_HIST and span_h < 2:
        print(f"[score] CẢNH BÁO: mới có {span_h:.1f} giờ lịch sử (<2 giờ) — đặc trưng lịch sử chưa đủ như lúc "
              f"huấn luyện; chạy với --bootstrap-hours 6 trước", flush=True)
    full = full[full["entity"].isin(set(new["entity"]))]
    return full.sort_values("window_end").groupby("entity", as_index=False).tail(1)


def score(df: pd.DataFrame, bundle: dict, thr_override: float | None) -> pd.DataFrame:
    cols = bundle["feature_cols"]
    missing = [c for c in cols if c not in df.columns]
    if missing:
        raise SystemExit(f"!! bảng đặc trưng thiếu cột {missing} — mô hình và featurizer lệch phiên")
    thr = bundle["threshold"] if thr_override is None else thr_override
    df = df.copy()
    df["risk"] = bundle["model"].predict_proba(df[cols])[:, 1]
    df["alert"] = df["risk"] >= thr
    return df.sort_values("risk", ascending=False)


def emit(df: pd.DataFrame, bundle: dict, out_dir: str, post: bool, incident_url: str) -> int:
    os.makedirs(out_dir, exist_ok=True)
    log = os.path.join(out_dir, "shadow_scores.jsonl")
    # Persisted score IDs survive process restarts. One writer owns an output
    # directory; revised/late data must use a new run rather than repost alerts.
    seen = set()
    if os.path.exists(log):
        with open(log) as previous:
            for line in previous:
                row = json.loads(line)
                if row.get("score_id"):
                    seen.add(row["score_id"])
    n_alert = 0
    with open(log, "a") as fh:
        for _, r in df.iterrows():
            identity = [bundle.get("model_id", bundle.get("scope")),
                        bundle["feature_cols"], float(r.get("effective_threshold", bundle["threshold"])),
                        str(r["entity"]), float(r["window_start"]), float(r["window_end"])]
            score_id = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
            if score_id in seen:
                continue
            rec = {"ts": datetime.now(timezone.utc).isoformat(), "entity": r["entity"],
                   "score_id": score_id,
                   "window_start": float(r["window_start"]), "window_end": float(r["window_end"]),
                   "risk": round(float(r["risk"]), 4), "alert": bool(r["alert"]),
                   "model_scope": bundle.get("scope"),
                   "model_id": bundle.get("model_id"),
                   "threshold": float(r.get("effective_threshold", bundle["threshold"])),
                   "warmup": bool(r.get("warmup", False))}
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            seen.add(score_id)
            if r["alert"]:
                n_alert += 1
                if post:
                    _post_alert(incident_url, rec)
    return n_alert


def _post_json(url: str, payload: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    return json.loads(urllib.request.urlopen(req, timeout=8).read())


def _post_alert(incident_url: str, rec: dict):
    """Phát cảnh báo do ML phát hiện: `POST /alerts` tạo gói bằng chứng (Loki ±cửa sổ,
    chấm ưu tiên, gửi mail) rồi `POST /evidence/{id}/risk-score` gắn điểm của mô hình
    vào đúng gói đó. Chỉ thông báo, không tự thực thi. Best-effort, nuốt lỗi để shadow
    loop không chết vì incident-analyzer trục trặc."""
    base = incident_url.rstrip("/")
    try:
        ev = _post_json(base + "/alerts", {
            "attack_type": "bola", "severity": "high", "verdict": "suspicious",
            "summary": f"ML shadow: nghi BOLA, thực thể {rec['entity']}, risk {rec['risk']:.2f} "
                       f"(ngưỡng {rec['threshold']:.2f})",
            "ts": rec["ts"], "entity": rec["entity"],
            "window_start": rec["window_start"], "window_end": rec["window_end"],
            "model_id": rec.get("model_id", rec["model_scope"]),
            "score_id": rec.get("score_id")})
        _post_json(f"{base}/evidence/{ev['evidence_id']}/risk-score", {
            "risk_score": rec["risk"], "model": f"xgboost-{rec['model_scope']}",
            "features": {"entity": rec["entity"], "window_start": rec["window_start"],
                         "window_end": rec["window_end"], "threshold": rec["threshold"]},
            "note": "shadow mode — chỉ cảnh báo, không thực thi"})
    except Exception as e:
        print(f"[score] (cảnh báo không gửi được: {e})", flush=True)


def run_once(args, bundle) -> int:
    now = time.time()
    df = featurize_recent(args.loki, args.window, args.step, now, state_dir=os.path.join(args.out, "state"))
    if df.empty:
        print(f"[score] {datetime.now().strftime('%H:%M:%S')} — không có cửa sổ nào trong {args.window}s gần nhất")
        return 0
    # A user-scoped BOLA model was never validated on workload entities such as
    # waf/opa. Keep their events for feature construction, but do not score them.
    # same-user describes the offline diagnostic cohort; production scores users,
    # not just the three attack accounts used in the experiment.
    if bundle.get("scope") in ("user", "same-user"):
        user = (df["entity_type"] == "user") if "entity_type" in df else df["entity"].astype(str).str.match(ev.USER_RE)
        df = df[user].copy()
    if df.empty:
        print("[score] không có người dùng phù hợp với phạm vi mô hình", flush=True)
        return 0
    df = score(df, bundle, args.threshold)
    df["effective_threshold"] = bundle["threshold"] if args.threshold is None else args.threshold
    # Match the minimum entity history used by evaluate.prepare. Scores during
    # cold start remain observable, but cannot emit an operational alert.
    df["warmup"] = df["hist_sec"] < bundle.get("warmup_sec", 1800) if "hist_sec" in df else True
    df.loc[df["warmup"], "alert"] = False
    n_alert = emit(df, bundle, args.out, args.post, args.incident_url)
    top = df.iloc[0]
    print(f"[score] {datetime.now().strftime('%H:%M:%S')} — {len(df)} thực thể, "
          f"{n_alert} cảnh báo (ngưỡng {bundle['threshold']:.3f}); "
          f"cao nhất: {top['entity']} risk={top['risk']:.3f}", flush=True)
    return n_alert


def selftest():
    """Kiểm phần CHẤM ĐIỂM (không cần Loki): tạo bảng đặc trưng giả đúng cột của
    mô hình đã đóng gói, chấm điểm, kiểm risk∈[0,1] và cờ alert đúng theo ngưỡng.
    Cần một artifact mô hình — bỏ qua (SKIP) nếu chưa có, để selftest không
    'đỏ' chỉ vì chưa train."""
    import random
    path = os.environ.get("MODEL", MODEL_DEFAULT)
    if not os.path.exists(path):
        print(f"[selftest] SKIP — chưa có {path} (chạy evaluate.py --save-model trước)")
        return
    b = load_bundle(path)
    cols = b["feature_cols"]
    rows = [{**{c: random.random() for c in cols}, "entity": f"e{i}",
             "window_start": 0.0, "window_end": 300.0} for i in range(20)]
    df = score(pd.DataFrame(rows), b, None)
    assert df["risk"].between(0, 1).all(), "risk phải ∈ [0,1]"
    assert (df["alert"] == (df["risk"] >= b["threshold"])).all(), "cờ alert phải khớp ngưỡng"
    assert df["risk"].is_monotonic_decreasing, "phải sắp theo risk giảm dần"
    print(f"[selftest] OK — chấm {len(df)} cửa sổ, {int(df['alert'].sum())} vượt ngưỡng "
          f"{b['threshold']:.3f}, risk∈[{df['risk'].min():.3f},{df['risk'].max():.3f}]")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("once", "loop"):
        p = sub.add_parser(name)
        p.add_argument("--model", default=MODEL_DEFAULT)
        p.add_argument("--loki", default="http://localhost:13100")
        p.add_argument("--window", type=int, default=fv.WINDOW)
        p.add_argument("--step", type=int, default=fv.STEP)
        p.add_argument("--out", default="results/c4/shadow")
        p.add_argument("--threshold", type=float, default=None, help="ghi đè ngưỡng của mô hình")
        p.add_argument("--post", action="store_true", help="phát cảnh báo (mặc: chỉ shadow, không phát)")
        p.add_argument("--incident-url", default="http://localhost:8091")
        p.add_argument("--bootstrap-hours", type=float, default=0,
                       help="dựng trước lịch sử N giờ từ Loki (khuyến nghị 6) trước khi chấm điểm")
        if name == "loop":
            p.add_argument("--interval", type=float, default=60)
    sub.add_parser("selftest")
    args = ap.parse_args()

    if args.cmd == "selftest":
        return selftest()
    bundle = load_bundle(args.model)
    print(f"[score] mô hình: {args.model} (scope={bundle.get('scope')}, ngưỡng={bundle['threshold']:.3f}, "
          f"{len(bundle['feature_cols'])} đặc trưng) — chế độ {'PHÁT cảnh báo' if args.post else 'SHADOW (chỉ ghi)'}")
    if args.bootstrap_hours > 0:
        bootstrap(args.loki, args.bootstrap_hours, args.window, args.step, time.time(),
                  os.path.join(args.out, "state"))
    if args.cmd == "once":
        return run_once(args, bundle)
    while True:
        try:
            run_once(args, bundle)
        except SystemExit:
            raise
        except Exception as e:
            print(f"[score] lỗi chu kỳ (bỏ qua, chạy tiếp): {e}", flush=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
