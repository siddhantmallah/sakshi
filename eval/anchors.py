"""Public anchors for Sakshi, Python standard library only.

Anchor-in: drand quicknet. Anchor-out: OpenTimestamps calendars, verified
against Bitcoin block headers fetched from blockstream.info. Mirrors
android/.../anchors/Anchors.kt so that a verifier on a laptop does not need
the app.
"""
import hashlib
import json
import time
import urllib.error
import urllib.request

DRAND_CHAIN = "52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971"
DRAND_GENESIS = 1692803367
DRAND_PERIOD = 3
DRAND = f"https://api.drand.sh/{DRAND_CHAIN}"
CALENDARS = ["https://a.pool.opentimestamps.org", "https://b.pool.opentimestamps.org"]
BLOCKS = "https://blockstream.info/api"
UA = {"User-Agent": "sakshi-eval"}

PENDING = bytes.fromhex("83dfe30d2ef90c8e")
BITCOIN = bytes.fromhex("0588960d73d71901")


def http(url, body=None, accept=None, timeout=20):
    h = dict(UA)
    if accept:
        h["Accept"] = accept
    req = urllib.request.Request(url, data=body, headers=h, method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def round_time(r):
    return DRAND_GENESIS + (r - 1) * DRAND_PERIOD


def drand(round_=None):
    t = time.perf_counter()
    code, b = http(f"{DRAND}/public/{'latest' if round_ is None else round_}")
    ms = (time.perf_counter() - t) * 1000
    if code != 200:
        raise RuntimeError(f"drand HTTP {code}")
    o = json.loads(b)
    return o, ms


def drand_hint(o):
    return json.dumps({"source": "drand", "chain": DRAND_CHAIN, "round": o["round"], "signature": o["signature"]},
                      separators=(",", ":"))


def verify_beacon(beacon: bytes, hint: str):
    """Return (unix_time, note) if drand confirms the beacon, else (None, note)."""
    try:
        rnd = json.loads(hint)["round"]
    except Exception:
        return None, "no drand round in hint"
    o, _ = drand(rnd)
    if bytes.fromhex(o["randomness"]) == beacon:
        return round_time(rnd), f"drand round {rnd} confirmed"
    return None, f"drand round {rnd} has a different value"


def ots_submit(digest: bytes):
    cals, notes = [], []
    t = time.perf_counter()
    for c in CALENDARS:
        try:
            code, b = http(f"{c}/digest", body=digest, accept="application/vnd.opentimestamps.v1")
            if code == 200:
                cals.append({"url": c, "receipt": b.hex()})
            else:
                notes.append(f"{c}: HTTP {code}")
        except Exception as e:  # noqa: BLE001 - record any failure
            notes.append(f"{c}: {e}")
    ms = (time.perf_counter() - t) * 1000
    if not cals:
        raise RuntimeError("no calendar accepted the digest: " + "; ".join(notes))
    hint = json.dumps({"source": "opentimestamps", "digest": digest.hex(), "submitted_unix": int(time.time()),
                       "calendars": cals}, separators=(",", ":"))
    return hint, ms, notes


class _R:
    def __init__(self, b):
        self.b, self.i = b, 0

    def u8(self):
        v = self.b[self.i]
        self.i += 1
        return v

    def take(self, n):
        v = self.b[self.i:self.i + n]
        if len(v) != n:
            raise ValueError("truncated timestamp")
        self.i += n
        return v

    def varuint(self):
        v, shift = 0, 0
        while True:
            x = self.u8()
            v |= (x & 0x7F) << shift
            if not x & 0x80:
                return v
            shift += 7

    def varbytes(self):
        return self.take(self.varuint())


def _op(tag, msg, r):
    if tag == 0xF0:
        return msg + r.varbytes()
    if tag == 0xF1:
        return r.varbytes() + msg
    if tag == 0x08:
        return hashlib.sha256(msg).digest()
    if tag == 0x02:
        return hashlib.sha1(msg).digest()
    if tag == 0x03:
        return hashlib.new("ripemd160", msg).digest()
    if tag == 0xF2:
        return msg[::-1]
    if tag == 0xF3:
        return msg.hex().encode()
    raise ValueError(f"unsupported OpenTimestamps op 0x{tag:02x}")


def leaves(serialized: bytes, msg: bytes):
    """Walk an OpenTimestamps timestamp tree from msg; yield attestation leaves."""
    out = []
    r = _R(serialized)

    def walk(m):
        def one(tag):
            if tag == 0x00:
                t = r.take(8)
                p = _R(r.varbytes())
                if t == PENDING:
                    out.append(("pending", p.varbytes().decode(), m))
                elif t == BITCOIN:
                    out.append(("bitcoin", p.varuint(), m))
                else:
                    out.append(("unknown", t.hex(), m))
            else:
                walk(_op(tag, m, r))

        tag = r.u8()
        while tag == 0xFF:
            one(r.u8())
            tag = r.u8()
        one(tag)

    walk(msg)
    return out


def block(height):
    code, h = http(f"{BLOCKS}/block-height/{height}")
    if code != 200:
        return None
    code, b = http(f"{BLOCKS}/block/{h.decode().strip()}")
    return json.loads(b) if code == 200 else None


def verify_published(head: bytes, hint: str):
    """Upgrade pending receipts and check Bitcoin attestations.
    Returns (earliest verified block time or None, list of notes)."""
    o = json.loads(hint)
    if bytes.fromhex(o["digest"]) != head:
        return None, ["receipt is for a different digest"]
    best, notes = None, []
    for cal in o["calendars"]:
        for kind, a, m in leaves(bytes.fromhex(cal["receipt"]), head):
            todo = []
            if kind == "bitcoin":
                todo.append((a, m))
            elif kind == "pending":
                code, b = http(f"{a}/timestamp/{m.hex()}", accept="application/vnd.opentimestamps.v1")
                if code != 200:
                    notes.append(f"{a}: still pending (HTTP {code})")
                    continue
                todo += [(h, m2) for k, h, m2 in leaves(b, m) if k == "bitcoin"]
                if not todo:
                    notes.append(f"{a}: upgraded receipt has no Bitcoin attestation yet")
            for height, m2 in todo:
                blk = block(height)
                if blk and bytes.fromhex(blk["merkle_root"])[::-1] == m2:
                    t = blk["timestamp"]
                    best = t if best is None else min(best, t)
                    notes.append(f"{cal['url']}: Bitcoin block {height} at {t} verified")
                else:
                    notes.append(f"{cal['url']}: Bitcoin block {height} does NOT match")
    return best, notes
