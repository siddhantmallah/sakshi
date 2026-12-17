"""Summarise raw CSVs in eval/results into Markdown tables.

    python eval/analyze.py > eval/results/SUMMARY.md

Only files that exist are summarised; nothing is estimated or filled in.
Percentiles use the 'inclusive' method of statistics.quantiles.
"""
import csv
import glob
import re
import os
import statistics as st
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
RES = os.path.join(HERE, "results")


def rows(path):
    with open(path, newline="") as f:
        meta = []
        lines = []
        for line in f:
            (meta if line.startswith("#") else lines).append(line)
    return meta, list(csv.DictReader(lines))


def pct(xs, p):
    if len(xs) == 1:
        return xs[0]
    return st.quantiles(xs, n=100, method="inclusive")[p - 1]


def fmt_ms(ns):
    return f"{ns / 1e6:.3f}"


def bench():
    for path in sorted(glob.glob(os.path.join(RES, "bench-*.csv"))):
        meta, rs = rows(path)
        print(f"\n### Crypto core timings: `{os.path.basename(path)}`\n")
        for m in meta:
            print(f"> {m.strip()[1:].strip()}  ")
        g = defaultdict(list)
        for r in rs:
            g[(r["op"], r["mode"])].append(int(r["ns"]))
        print("\n| Operation | Mode | n | median ms | p95 ms | p99 ms | max ms |")
        print("| --- | --- | --- | --- | --- | --- | --- |")
        for (op, mode), xs in sorted(g.items()):
            xs.sort()
            print(f"| {op} | {mode} | {len(xs)} | {fmt_ms(st.median(xs))} | {fmt_ms(pct(xs, 95))} | "
                  f"{fmt_ms(pct(xs, 99))} | {fmt_ms(xs[-1])} |")


def ble_runs():
    for path in sorted(glob.glob(os.path.join(RES, "ble-runs*.csv"))):
        meta, rs = rows(path)
        print(f"\n### BLE handshakes, laptop initiator: `{os.path.basename(path)}`\n")
        for m in meta:
            print(f"> {m.strip()[1:].strip()}  ")
        g = defaultdict(list)
        for r in rs:
            g[(r["label"], r["attack"], r["mode"])].append(r)
        print("\n| Condition | Attack | Mode | n | success | success once connected | median handshake ms | p95 ms | median connect ms | "
              "protocol bytes (sent+recv) | GATT bytes | median RTT hint ms | failures (stage: count) |")
        print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        for (label, attack, mode), rr in g.items():
            ok = [r for r in rr if r["ok"] == "true"]
            hs = sorted(float(r["handshake_ms"]) for r in ok)
            cn = sorted(float(r["connect_ms"]) for r in rr if float(r["connect_ms"] or 0) > 0)
            rtt = sorted(int(r["rtt_median_us"]) / 1000 for r in ok if r["rtt_median_us"])
            fails = defaultdict(int)
            for r in rr:
                if r["ok"] != "true":
                    fails[r["fail_stage"]] += 1
            pb = {int(r["proto_sent"]) + int(r["proto_recv"]) for r in ok}
            conn = [r for r in rr if r["fail_stage"] not in ("scan", "connect")]
            sc = f"{len(ok)}/{len(conn)}"
            gb = sorted(int(r["gatt_sent"]) + int(r["gatt_recv"]) for r in ok)
            print(f"| {label} | {attack} | {mode} | {len(rr)} | {len(ok)}/{len(rr)} | {sc} | "
                  f"{st.median(hs):.0f} | {pct(hs, 95):.0f} | " if hs else f"| {label} | {attack} | {mode} | {len(rr)} | 0/{len(rr)} | {sc} | – | – | ",
                  end="")
            print(f"{st.median(cn):.0f} | " if cn else "– | ", end="")
            print(f"{'/'.join(map(str, sorted(pb))) or '–'} | {st.median(gb):.0f} | " if gb else "– | – | ", end="")
            print(f"{st.median(rtt):.1f} | " if rtt else "– | ", end="")
            print(", ".join(f"{k}: {v}" for k, v in fails.items()) or "none", "|")
        reasons = defaultdict(int)
        for r in rs:
            if r["ok"] != "true":
                reasons[(r["label"], r["attack"], r["reason"][:90])] += 1
        if reasons:
            print("\nFailure reasons:\n")
            for (label, attack, reason), n in sorted(reasons.items()):
                print(f"- {label} / {attack}: {n} x `{reason}`")


DISTANCE = ["0.5m-los", "1m-los", "2m-los", "5m-los", "10m-los", "2m-wall", "5m-wall"]
HONEST = ["lt1m-los-classical-k5-v2", "lt1m-los-classical-k0-v2", "lt1m-los-hybrid-k5"] + DISTANCE


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * ((p * (1 - p) / n + z * z / (4 * n * n)) ** 0.5) / d
    return (max(0.0, c - h), min(1.0, c + h))


def sec_in_min(r):
    return (int(r["ts_utc_ms"]) / 1000) % 60


def near_boundary(r):
    """Run started between 2 s before and 9 s after a UTC minute boundary."""
    s = sec_in_min(r)
    return s >= 58 or s < 9


def distance():
    _, rs = rows(os.path.join(RES, "ble-runs.csv"))
    print("\n### Failure rate vs distance (classical, K = 5, phone unplugged; `ble-runs.csv`)\n")
    print("Failure classes: *epoch* = phone aborted with WrongEpoch; *rotation* = scan or connect failure "
          "that started between 2 s before and 9 s after a minute boundary; *other* = any other failure.\n")
    print("| Condition | n | success | 95% CI (Wilson) | median RSSI dBm | median handshake ms | p95 ms | "
          "median RTT hint ms | epoch | rotation | other |")
    print("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for label in DISTANCE:
        rr = [r for r in rs if r["label"] == label]
        if not rr:
            continue
        ok = [r for r in rr if r["ok"] == "true"]
        hs = sorted(float(r["handshake_ms"]) for r in ok)
        rssi = [int(r["rssi"]) for r in ok]
        rtt = [int(r["rtt_median_us"]) / 1000 for r in ok if r["rtt_median_us"]]
        bad = [r for r in rr if r["ok"] != "true"]
        ep = sum("WrongEpoch" in r["reason"] for r in bad)
        rot = sum(r["fail_stage"] in ("scan", "connect") and near_boundary(r) for r in bad)
        lo, hi = wilson(len(ok), len(rr))
        print(f"| {label} | {len(rr)} | {len(ok)}/{len(rr)} | {lo:.2f}-{hi:.2f} | {st.median(rssi):.1f} | "
              f"{st.median(hs):.0f} | {pct(hs, 95):.0f} | {st.median(rtt):.1f} | {ep} | {rot} | {len(bad) - ep - rot} |")

    print("\n### Failures and the epoch boundary (all honest over-the-air conditions)\n")
    print("Conditions: " + ", ".join(HONEST) + ".\n")
    hon = [r for r in rs if r["label"] in HONEST]
    print("| Run started | runs | succeeded | scan/connect failures | WrongEpoch aborts |")
    print("| --- | --- | --- | --- | --- |")
    for name, g in (("2 s before to 9 s after a minute boundary", [r for r in hon if near_boundary(r)]),
                    ("any other time", [r for r in hon if not near_boundary(r)])):
        print(f"| {name} | {len(g)} | {sum(r['ok'] == 'true' for r in g)} | "
              f"{sum(r['fail_stage'] in ('scan', 'connect') for r in g)} | {sum('WrongEpoch' in r['reason'] for r in g)} |")
    we = sorted(round(sec_in_min(r), 1) for r in hon if "WrongEpoch" in r["reason"])
    print(f"\nWrongEpoch aborts started at these seconds into the minute: {', '.join(map(str, we))}.")


def rtts():
    for path in sorted(glob.glob(os.path.join(RES, "ble-rtt*.csv"))):
        meta, rs = rows(path)
        g = defaultdict(list)
        for r in rs:
            g[(r["label"], r["delay_ms"])].append(int(r["rtt_us"]) / 1000)
        print(f"\n### GATT round-trip time (proximity hint): `{os.path.basename(path)}`\n")
        print("| Condition | Added delay ms | n | min ms | median ms | p95 ms | max ms |")
        print("| --- | --- | --- | --- | --- | --- | --- |")
        for (label, d), xs in g.items():
            xs.sort()
            print(f"| {label} | {d} | {len(xs)} | {xs[0]:.1f} | {st.median(xs):.1f} | {pct(xs, 95):.1f} | {xs[-1]:.1f} |")


def phone_handshakes():
    for path in sorted(glob.glob(os.path.join(RES, "**", "handshakes_phone.csv"), recursive=True)):
        meta, rs = rows(path)
        print(f"\n### Phone-side handshake log: `{os.path.relpath(path, RES)}`\n")
        for m in meta:
            print(f"> {m.strip()[1:].strip()}  ")
        ok = [r for r in rs if r["ok"] == "true"]
        hs = sorted(float(r["handshake_ms"]) for r in ok)
        print(f"\n- rows: {len(rs)}, successful: {len(ok)}")
        if hs:
            print(f"- phone-measured handshake (Hello received to Sign_B confirmed): median {st.median(hs):.0f} ms, "
                  f"p95 {pct(hs, 95):.0f} ms, n={len(hs)}")
        mtus = sorted({r['mtu'] for r in rs})
        print(f"- negotiated ATT MTU values seen: {', '.join(mtus)}")


# Bluetooth was off or BLE-only (not full on) in these windows, from the
# phone's own Bluetooth activity history (results/phone/bt-history-20261214.txt).
# battery_phone.csv has no adapter-state column, so samples inside them are
# excluded by hand; battery_phone_v2.csv logs the state itself.
BT_NOT_ON_MS = [
    # 2026-12-14 01:25:23 IST off via system UI; BLE-only from 01:55; on 08:02:16 IST
    (1797191723120, 1797215536272),
]


POOL_MIN_MINUTES = 30


def clean(r, mode):
    """Usable for a drain figure: unplugged, screen off, Bluetooth fully on
    and, in scan mode, the scan registered."""
    if r["plugged"] != "0" or r["screen_on"] != "false":
        return False
    t = int(r["ts_utc_ms"])
    if any(a <= t <= b for a, b in BT_NOT_ON_MS):
        return False
    if r.get("bt_state") is not None:
        if r["bt_state"] != "12":
            return False
        if mode == "scan" and r["scanning"] != "true":
            return False
    return True


def battery():
    """Drain is computed only over the longest run of consecutive clean samples
    (see clean()): USB charging or a lit screen would swamp the radio's cost,
    and a scan run with Bluetooth off measures nothing."""
    for path in sorted(glob.glob(os.path.join(RES, "**", "battery_phone*.csv"), recursive=True)):
        meta, rs = rows(path)
        print(f"\n### Battery: `{os.path.relpath(path, RES)}`\n")
        for m in meta:
            print(f"> {m.strip()[1:].strip()}  ")
        g = defaultdict(list)
        for r in rs:
            if r["run"].startswith("smoketest"):  # 1-minute checks of the logger
                continue
            g[(r["run"], r["mode"])].append(r)
        print("\n| Run | Mode | samples | unplugged | screen on | longest clean stretch, min | "
              "charge used in it, mAh | mAh per hour | mean temp °C |")
        print("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
        pool = defaultdict(lambda: [0.0, 0.0, 0])  # (plan, mode) -> [mAh, h, stretches]
        for (run, mode), rr in g.items():
            best, cur = [], []
            for r in rr:
                if clean(r, mode):
                    cur.append(r)
                    if len(cur) > len(best):
                        best = list(cur)
                else:
                    cur = []
            unpl = sum(r["plugged"] == "0" for r in rr)
            scr = sum(r["screen_on"] == "true" for r in rr)
            if len(best) >= 2:
                mins = (int(best[-1]["ts_utc_ms"]) - int(best[0]["ts_utc_ms"])) / 60000
                used = (int(best[0]["charge_counter_uah"]) - int(best[-1]["charge_counter_uah"])) / 1000
                temp = st.mean(int(r["temp_decic"]) for r in best) / 10
                print(f"| {run} | {mode} | {len(rr)} | {unpl} | {scr} | {mins:.1f} | {used:.0f} | "
                      f"{used / (mins / 60):.0f} | {temp:.1f} |")
                m = re.match(r"(.*)-\d+-" + re.escape(mode) + "$", run)
                if m and mins >= POOL_MIN_MINUTES:
                    p = pool[(m.group(1), mode)]
                    p[0] += used
                    p[1] += mins / 60
                    p[2] += 1
            else:
                print(f"| {run} | {mode} | {len(rr)} | {unpl} | {scr} | none | – | – | – |")
        print("\nThe charge counter moves in 5,000 µAh steps on the SM-S948B, so a stretch "
              "needs to be long for the per-hour figure to mean anything.")
        if pool:
            print(f"\nPooled per plan over clean stretches of at least {POOL_MIN_MINUTES} min "
                  "(total charge / total time):\n")
            print("| Plan | Mode | stretches | hours | mAh | mAh per hour |")
            print("| --- | --- | --- | --- | --- | --- |")
            for (plan, mode), (mah, h, n) in sorted(pool.items()):
                print(f"| {plan} | {mode} | {n} | {h:.2f} | {mah:.0f} | {mah / h:.1f} |")


def adverts():
    for path in sorted(glob.glob(os.path.join(RES, "adverts*.csv"))):
        meta, rs = rows(path)
        if not rs:
            continue
        print(f"\n### Advertising address and token rotation: `{os.path.basename(path)}`\n")
        seq = []
        for r in rs:
            key = (r["address"], r["token"])
            if not seq or seq[-1][0] != key:
                seq.append([key, int(r["ts_ms"]), int(r["ts_ms"])])
            else:
                seq[-1][2] = int(r["ts_ms"])
        addrs, toks = [], []
        for (addr, tok), t0, t1 in seq:
            if not addrs or addrs[-1][0] != addr:
                addrs.append([addr, t0, t1])
            else:
                addrs[-1][2] = t1
            if tok and (not toks or toks[-1][0] != tok):
                toks.append([tok, t0, t1])
            elif tok:
                toks[-1][2] = t1
        span = (int(rs[-1]["ts_ms"]) - int(rs[0]["ts_ms"])) / 60000
        print(f"- observed for {span:.1f} min, {len(rs)} advertisement reports")
        addrs = {r["address"] for r in rs}
        toks = defaultdict(set)
        for r in rs:
            if r["token"]:
                toks[r["token"]].add(r["address"])
        per_addr = defaultdict(set)
        for r in rs:
            if r["token"]:
                per_addr[r["address"]].add(r["token"])
        print(f"- distinct addresses: {len(addrs)}; distinct tokens: {len(toks)}; tokens seen under more than one "
              f"address: {sum(len(v) > 1 for v in toks.values())}; addresses carrying more than one token: "
              f"{sum(len(v) > 1 for v in per_addr.values())}")
        # Per UTC minute (one epoch): how many addresses carried real traffic?
        # Isolated late reports of an old address are not a second advertiser.
        win = defaultdict(lambda: defaultdict(int))
        for r in rs:
            win[int(r["ts_ms"]) // 60000][r["address"]] += 1
        full = sorted(win)[1:-1]
        majors = defaultdict(int)
        shares = []
        for w in full:
            c = win[w]
            majors[sum(1 for v in c.values() if v >= 10)] += 1
            shares.append(max(c.values()) / sum(c.values()))
        if full:
            print(f"- full one-minute windows: {len(full)}; windows by number of addresses with >= 10 reports: "
                  f"{dict(sorted(majors.items()))}")
            print(f"- share of a window's reports from its dominant address: min {min(shares):.3f}, "
                  f"median {st.median(shares):.3f}")
        firsts = defaultdict(lambda: None)
        for r in rs:
            if firsts[r["address"]] is None:
                firsts[r["address"]] = int(r["ts_ms"])
        offs = sorted((t % 60000) / 1000 for t in list(firsts.values())[1:])
        if offs:
            print(f"- a new address was first heard {offs[0]:.1f} to {offs[-1]:.1f} s after a minute boundary "
                  f"(median {st.median(offs):.1f} s, n={len(offs)})")


def e2e():
    path = os.path.join(RES, "anchors_e2e.csv")
    if not os.path.exists(path):
        return
    meta, rs = rows(path)
    print("\n### Real anchors end to end (`anchors_e2e.csv`)\n")
    for m in meta:
        print(f"> {m.strip()[1:].strip()}  ")
    print("\n| Run | Phase | Key | Value |\n| --- | --- | --- | --- |")
    for r in rs:
        print(f"| {r['dir']} | {r['phase']} | {r['key']} | {r['value']} |")


if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8")
    print("# Sakshi evaluation summary (generated by eval/analyze.py from eval/results)")
    bench()
    ble_runs()
    distance()
    rtts()
    phone_handshakes()
    battery()
    adverts()
    e2e()
