# Evaluation

Rule: every number in the paper comes from a raw CSV in `results/` whose
first line names the device, OS, date and the script that produced it.
`python eval/analyze.py > eval/results/SUMMARY.md` rebuilds all tables.

| What | Script | Needs | Output |
| --- | --- | --- | --- |
| Crypto timings, classical vs hybrid (laptop) | `run_bench.sh host` | laptop | `bench-host-*.csv` |
| Crypto timings on the phone | `run_bench.sh phone` | phone on adb | `bench-phone-*.csv` |
| Real anchors: drand, OpenTimestamps, Bitcoin | `anchor_e2e.py start/finish` | internet | `anchors_e2e.csv`, `e2e-*/` |
| Verify any proof against real anchors | `fetch_anchors.py` + `sakshi verify` | internet | anchor table |
| BLE handshake latency, bytes, failure rate vs distance/wall | `run_ble.sh LABEL [--hybrid]` | phone + laptop placed at the distance | `ble-runs.csv`, `ble-rtt.csv` |
| Attacks: replay, wrong epoch, tampered head, relay delay | `run_attacks.sh` | phone + laptop | `ble-runs.csv` |
| Battery per hour of scanning vs idle | `run_battery.sh plan idle:60,scan:60,...` (start before bed), then `pull` | phone unplugged, locked and still overnight, Bluetooth on (no bedtime routine that turns it off) | `phone/battery_phone_v2.csv` (adapter state and scan registration logged per sample; v1 file has neither) |
| Advertising address rotation | `run_adverts.sh 60` | phone in responder mode | `adverts.csv` |
| Phone-side handshake log | (written by the app) `run_battery.sh pull` | phone | `phone/handshakes_phone.csv` |

## Phone set-up for BLE runs

    adb install -r android/app/build/outputs/apk/debug/app-debug.apk
    # open the app once, create an identity, turn on
    # "Accept Bluetooth-only encounters" (Identity tab), then:
    adb shell am start-foreground-service -n org.sakshi.app/.eval.EvalService \
        --es mode responder --ei minutes 180 --es run ble

The laptop runs the unmodified Rust core as the initiator (`blepeer`), the
phone runs the app as the responder. Both sides log.

## What the set-up cannot measure

- **Secure ranging (UWB / Channel Sounding):** needs two capable phones and
  the ranging exchange inside the handshake, which is not implemented.
- **Phone-to-phone handshakes:** need a second phone.
- **Link-layer bytes and retransmissions:** need a BLE sniffer.
- **A real relay:** the relay-delay attack adds delay in the laptop's
  software; it shows what the GATT round-trip hint does under a relay, not
  the performance of relay hardware.
