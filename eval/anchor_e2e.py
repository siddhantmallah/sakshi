"""End-to-end test of the REAL anchor network (drand + OpenTimestamps +
Bitcoin) with the exact device API the app uses (sakshi-dev).

The encounter itself runs over a simulated link (in memory, UNRANGED), so
this measures anchors and proofs, not radio.

    python eval/anchor_e2e.py start  --dir eval/results/e2e-1
    ... wait for Bitcoin confirmation (typically hours) ...
    python eval/anchor_e2e.py finish --dir eval/results/e2e-1

Rows go to eval/results/anchors_e2e.csv.
"""
import argparse
import json
import os
import platform
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import anchors  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
EXE = ".exe" if os.name == "nt" else ""
DEV = os.path.join(HERE, "..", "target", "release", "sakshi-dev" + EXE)
SAKSHI = os.path.join(HERE, "..", "target", "release", "sakshi" + EXE)
CSV = os.path.join(HERE, "results", "anchors_e2e.csv")


def run(*args):
    return subprocess.run(list(args), capture_output=True, text=True, check=True).stdout.strip()


def log(row):
    new = not os.path.exists(CSV)
    os.makedirs(os.path.dirname(CSV), exist_ok=True)
    with open(CSV, "a") as f:
        if new:
            f.write(f"# cpu={platform.processor()} os={platform.platform()} script=eval/anchor_e2e.py\n")
            f.write("ts_unix,dir,phase,key,value\n")
        for k, v in row.items():
            f.write(f"{int(time.time())},{ARGS.dir},{ARGS.cmd},{k},{v}\n")


def start(d):
    os.makedirs(d, exist_ok=True)
    a, b = os.path.join(d, "a.state"), os.path.join(d, "b.state")
    run(DEV, "new", a, "--allow-unranged")
    run(DEV, "new", b, "--allow-unranged")
    o, drand_ms = anchors.drand()
    t_fetch = time.time()
    hint = anchors.drand_hint(o)
    for s in (a, b):
        run(DEV, "anchor-in", s, o["randomness"], hint)
    print(run(DEV, "meet", a, b, "--unranged"))
    t_meet = time.time()
    head = run(DEV, "head", a)
    ots_hint, ots_ms, notes = anchors.ots_submit(bytes.fromhex(head))
    t_sub = time.time()
    run(DEV, "mark-published", a, head, ots_hint)
    run(DEV, "opening", b, "1", os.path.join(d, "b.opening"))
    print(run(DEV, "export", a, "1", os.path.join(d, "proof.bin"), "--witness-opening", os.path.join(d, "b.opening")))
    size = os.path.getsize(os.path.join(d, "proof.bin"))
    receipts = [len(c["receipt"]) // 2 for c in json.loads(ots_hint)["calendars"]]
    with open(os.path.join(d, "start.json"), "w") as f:
        json.dump({"drand_round": o["round"], "drand_time": anchors.round_time(o["round"]), "fetched": t_fetch,
                   "meet": t_meet, "submitted": t_sub, "head": head}, f, indent=1)
    log({"drand_round": o["round"], "drand_fetch_ms": f"{drand_ms:.0f}",
         "drand_age_at_fetch_s": f"{t_fetch - anchors.round_time(o['round']):.1f}",
         "ots_submit_ms": f"{ots_ms:.0f}", "ots_calendars_ok": len(receipts),
         "ots_receipt_bytes": "/".join(map(str, receipts)), "ots_errors": "|".join(notes) or "none",
         "proof_bytes": size})
    print(f"proof {size} bytes; receipts {receipts} bytes; drand {drand_ms:.0f} ms; OTS {ots_ms:.0f} ms")


def finish(d):
    st = json.load(open(os.path.join(d, "start.json")))
    p = os.path.join(d, "proof.bin")
    out = os.path.join(d, "anchors.txt")
    print(run(sys.executable, os.path.join(HERE, "fetch_anchors.py"), p, "--out", out, "--sakshi", SAKSHI))
    pub = None
    for line in open(out):
        if line.startswith("published "):
            pub = int(line.split()[2])
    res = subprocess.run([SAKSHI, "verify", p, "--anchors", out, "--allow-unranged",
                          "--max-window-secs", "86400"], capture_output=True, text=True)
    print(res.stdout)
    row = {"verify_exit": res.returncode}
    if pub is not None:
        row["bitcoin_block_time"] = pub
        row["submit_to_block_time_s"] = int(pub - st["submitted"])
        row["bracket_width_s"] = int(pub - st["drand_time"])
    else:
        row["bitcoin_block_time"] = "pending"
    log(row)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["start", "finish"])
    ap.add_argument("--dir", required=True)
    ARGS = ap.parse_args()
    (start if ARGS.cmd == "start" else finish)(ARGS.dir)
