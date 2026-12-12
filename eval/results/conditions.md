# Conditions behind each label in ble-runs.csv / ble-rtt.csv

Devices: laptop (Intel Core Ultra 7 258V, Intel Wireless Bluetooth, Windows
11, `blepeer` as initiator) and Samsung SM-S948B (Android 17, build
CP4A.261205.008, Sakshi app as responder via EvalService). The phone stayed
connected to the laptop by USB (for adb) during all runs.

| Label | Date (UTC) | Distance and path | Phone hybrid mode | Notes |
| --- | --- | --- | --- | --- |
| smoke | 2026-12-12 | under 1 m, line of sight | on | before the MTU fix; 20-byte indications; not used for results |
| smoke2 | 2026-12-12 | under 1 m, line of sight | off | after the MTU fix; 3 runs, smoke test only |
| desk-classical-k5 | 2026-12-12 | under 1 m, line of sight (reported by the operator, not measured with a tape) | off | 5 GATT round trips each side |
| desk-classical-k0 | 2026-12-12 | as above | off | no round trips: protocol messages only |
| smoke3 | 2026-12-12 | as above | off | harness fix check, 3 runs |
| lt1m-los-classical-k5-v2 | 2026-12-12 | as above | off | same as desk-classical-k5, fixed harness |
| lt1m-los-classical-k0-v2 | 2026-12-12 | as above | off | same as desk-classical-k0, fixed harness |
| lt1m-los-hybrid-k5 | 2026-12-12 | as above | on | laptop `--hybrid`: both offer ML-DSA-44, records are hybrid |
| attack-replay, attack-wrong-epoch, attack-tamper-head, attack-relay-delay-50, attack-relay-delay-500 | 2026-12-12 | as above | on (could not be switched off: the phone dropped off USB) | laptop classical, so records are classical but the phone's Hello carries its ML-DSA key (1,418 bytes). Replay: the first run of the condition captures an honest Hello_A and Head_A, every later run replays them. Relay delay: the laptop sleeps D ms before every write, including PONGs |

## Harness fault in desk-classical-k5 / -k0 (kept, not hidden)

All 12 connect failures in those two conditions (6 each) were the laptop
connecting to a Bluetooth address the phone had already retired: the phone
changes address every epoch, btleplug keeps old peripherals, and the first
`blepeer` picked the strongest RSSI among all known peripherals. No Sakshi
message was exchanged in those runs. From smoke3 on, `blepeer` connects to
the first Sakshi advertisement heard in the current scan. Remaining connect
failures are Windows connection set-up failures, also before any Sakshi
message.

## Distance series (2026-12-12, 21:36-22:47 IST)

Phone unplugged from USB for every distance run (the cable does not reach
5 m), hybrid off (checked from the byte counts: 222 protocol bytes received,
14 indications), Sakshi app at commit 72651b2 (state sealed with a
StrongBox-wrapped data key; before that commit each post-handshake save took
about 8 s). Laptop not moved; the operator moved the phone and was asked to
measure centre to centre with a tape and to keep out of the line between
the devices. Distances are as reported by the operator, not checked by us.

| Label | Distance and path | Notes |
| --- | --- | --- |
| check-0.5m, check2-0.5m, check3 | single check runs | not used: check-0.5m was still hybrid; check2 found no advertisement because the app had stopped (ANR, fixed in 72651b2); check3 verified classical after the fix (phone plugged in) |
| 0.5m-los | 0.5 m, line of sight | runs 28-29 heard no advertisement; a scan right after heard the phone at -92 dBm, then -40 dBm, so the path was probably blocked or the phone moved. The operator was asked and did not say. Kept as failures |
| 1m-los | 1 m, line of sight | |
| 2m-los | 2 m, line of sight | |
| 5m-los | 5 m, line of sight | |
| 10m-los | 10 m, line of sight | |
| 2m-wall | about 2 m, phone on the other side of an interior brick wall | material reported by the operator after the runs; wall thickness and each device's distance from the wall not recorded |
| 5m-wall | about 5 m, through the same brick wall | Median RSSI -91 dBm. A 15 s scan right after the run heard the phone at -89 to -97 dBm with 26 reports (73 in 20 s at close range), so advertisements were being lost. First condition with failures away from the epoch boundary: one scan miss at 33 s and three consecutive `discover: Not connected` at 13-18 s into the minute |
| void-2m-wall-not-placed | phone still beside the laptop, on USB | started as "2m-wall" before the phone had been moved; stopped by the operator after 15 runs and relabelled. Not a wall condition; not used |

## Failures cluster at the epoch boundary

`ts_utc_ms` is taken at the start of each run (before the scan). Every
`WrongEpoch` abort started 52.9-53.8 s into a UTC minute: scan and connect
take about 6 s, so the phone receives the laptop's Sign message after the
minute changed. 16 of 18 connect failures (in the lt1m v2, hybrid and
distance conditions) started between 2 s before and 9 s after a minute
boundary, when the phone rotates its address. In 10m-los the run cadence
(about 9.6 s, shortened after each failure) locked onto that phase, which is
why that condition has 4 of each.
