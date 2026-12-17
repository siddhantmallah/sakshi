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

## Battery attempts (12-14 Dec 2026): no clean hour yet

Same phone, `EvalService` modes `idle` and `scan` (continuous LOW_LATENCY
scan with a service-UUID filter, no wake lock). `eval/analyze.py` uses only
the longest stretch of samples that were unplugged, screen off and (from the
v2 log on) taken with Bluetooth fully on and the scan registered.

| Run | What happened | Used |
| --- | --- | --- |
| battery-scan-20261212T1835Z | stopped after 7 min of a 60 min plan was believed done; phone plugged in for about half the samples, screen on in 59 of 60 | no |
| battery-scan-20261213T1615Z | scan ran the full hour (Bluetooth stats: LOW_LATENCY, 3,600,006 ms, no suspend, 0 results), but the screen was on in 22 of 48 samples (lift-to-wake and double-tap-to-wake are on; screen timeout 10 min). Longest clean stretch 15.9 min, 35 mAh, about 132 mAh/h; with 5 mAh counter steps that is too coarse to report | no |
| battery-plan-20261213T1739Z-1..6 | overnight, idle and scan alternating. Phone in use or on USB until 01:27. At 01:25:23 Bluetooth was switched off through the system UI; at 01:55:25 a Samsung service put it in BLE-only mode; it was back fully on only at 08:02:16 (`results/phone/bt-history-20261214.txt`). The Bluetooth scan statistics since 01:55 list no scan from the app, so steps 4 and 6 never scanned. The idle steps from 01:25 are a Bluetooth-off baseline, not the idle baseline wanted | no |

The v1 log had no adapter-state column; `analyze.py` excludes the
Bluetooth-off window by hand. `battery_phone_v2.csv` (from 14 Dec) logs
the adapter state and whether the scan is registered, and the scan is
re-registered if Bluetooth comes back on mid-run.
| battery-day-20261214T0321Z-1..30 | day log, 30 min idle / 30 min scan, phone in normal use 08:51-23:59. Bluetooth on and scan registered in every sample, but clean stretches were 1-22 min and followed use (33-39 °C) | no |
| battery-24h-20261216T0157Z-1..24 | 60 min idle / 60 min scan from 07:27 on 16 Dec; stopped at 07:46 on 17 Dec. Bluetooth stayed on (history in `results/phone/bt-scanstats-20261217.txt`; last switch before the run was at 01:15 on 16 Dec). Steps 19-24 (01:39-07:34 on 17 Dec) are clean: phone locked, unplugged, still. Bluetooth statistics show each scan step ran LOW_LATENCY for its whole length, no suspension, 0 results | steps 19-24 (Table G) |

The service sampled only 3-9 times per hour in deep sleep; the drain is
taken from the first and last sample of each stretch. The 47 min
unplugged screen-off stretch of the 12 Dec `ble` responder run (128 mAh/h)
held a partial wake lock and handled handshakes; its conditions were not
controlled and it is not reported.
