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

Distances other than "under 1 m" and the wall cases have not been run.
