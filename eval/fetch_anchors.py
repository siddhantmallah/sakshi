"""Look up a proof's anchor times yourself and write an anchor table for
`sakshi verify --anchors`.

    python eval/fetch_anchors.py PROOF.bin --out anchors.txt [--sakshi PATH]

The proof file's hints only say WHERE to look (drand round, OpenTimestamps
receipt). Times come from drand and from Bitcoin block headers, never from
the proof.
"""
import argparse
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import anchors  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SAKSHI = os.path.join(HERE, "..", "target", "release", "sakshi.exe" if os.name == "nt" else "sakshi")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("proof")
    ap.add_argument("--out", required=True)
    ap.add_argument("--sakshi", default=DEFAULT_SAKSHI)
    a = ap.parse_args()
    out = subprocess.run([a.sakshi, "inspect", a.proof], capture_output=True, text=True, check=True).stdout
    hints = {}
    beacons, heads = set(), set()
    for line in out.splitlines():
        f = line.split(" ", 3)
        if f[0] == "beacon":
            beacons.add(f[1])
        elif f[0] == "published":
            heads.add(f[1])
        elif f[0] == "hint":
            hints[(f[1], f[2])] = f[3]
    rows = ["# anchor times looked up by eval/fetch_anchors.py; not taken from the proof"]
    for b in sorted(beacons):
        h = hints.get(("beacon", b))
        t, note = anchors.verify_beacon(bytes.fromhex(b), h) if h else (None, "no hint")
        print(f"anchor-in  {b[:16]}..  {t}  {note}")
        if t is not None:
            rows.append(f"beacon {b} {t}")
    for hd in sorted(heads):
        h = hints.get(("published", hd))
        t, notes = anchors.verify_published(bytes.fromhex(hd), h) if h else (None, ["no hint"])
        print(f"anchor-out {hd[:16]}..  {t}  {'; '.join(notes)}")
        if t is not None:
            rows.append(f"published {hd} {t}")
    with open(a.out, "w") as f:
        f.write("\n".join(rows) + "\n")
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
