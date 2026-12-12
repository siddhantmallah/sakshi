#!/usr/bin/env bash
# Crypto-core timings (classical vs hybrid) on the laptop and/or the phone.
#   eval/run_bench.sh host            # laptop, release build
#   eval/run_bench.sh phone [SERIAL]  # cross-compiled CLI run over adb shell
# Output: eval/results/bench-<where>-<model>-<date>.csv (raw, one row per run)
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash: do not rewrite /data/... phone paths
cd "$(dirname "$0")/.."
D=$(date -u +%Y-%m-%dT%H%M%SZ)
ITERS=${ITERS:-500}
case "${1:-host}" in
  host)
    cargo build --release -q -p sakshi --bin sakshi
    OUT=eval/results/bench-host-laptop-$D.csv
    POWER=$(powershell.exe -NoProfile -Command "(Get-CimInstance -Namespace root/wmi -ClassName BatteryStatus | Select-Object -First 1).PowerOnline" 2>/dev/null | tr -d "\r")
    CPU=$(powershell.exe -NoProfile -Command "(Get-CimInstance Win32_Processor).Name" 2>/dev/null | tr -d '\r' | tr ' ' '-')
    { echo "# device=laptop cpu=$CPU ac_power=$POWER os=$(uname -s) date=$D script=eval/run_bench.sh cmd='target/release/sakshi bench --iters $ITERS'"
      ./target/release/sakshi bench --iters "$ITERS" --label laptop; } > "$OUT"
    ;;
  phone)
    S=${2:+-s $2}
    cargo ndk -t arm64-v8a -P 33 build --release -q -p sakshi --bin sakshi
    adb $S push target/aarch64-linux-android/release/sakshi /data/local/tmp/sakshi >/dev/null
    adb $S shell chmod 755 /data/local/tmp/sakshi
    MODEL=$(adb $S shell getprop ro.product.model | tr -d '\r')
    REL=$(adb $S shell getprop ro.build.version.release | tr -d '\r')
    BUILD=$(adb $S shell getprop ro.build.display.id | tr -d '\r')
    SOC=$(adb $S shell getprop ro.soc.model | tr -d '\r')
    LEVEL=$(adb $S shell dumpsys battery | grep -m1 -E '^  level:' | tr -dc '0-9')
    USBP=$(adb $S shell dumpsys battery | grep -m1 -E '^  USB powered:' | awk '{print $3}' | tr -d '\r')
    TEMP=$(adb $S shell dumpsys battery | grep -m1 -E '^  temperature:' | tr -dc '0-9')
    OUT=eval/results/bench-phone-$MODEL-$D.csv
    { echo "# device=$MODEL soc=$SOC android=$REL build=$BUILD battery_level=$LEVEL usb_powered=$USBP batt_temp_decic=$TEMP date=$D script=eval/run_bench.sh cmd='adb shell /data/local/tmp/sakshi bench --iters $ITERS' note='runs as shell user, not inside the app process'"
      adb $S shell /data/local/tmp/sakshi bench --iters "$ITERS" --label "$MODEL" | tr -d '\r'; } > "$OUT"
    ;;
  *) echo "usage: $0 host|phone [serial]"; exit 2 ;;
esac
echo "wrote $OUT"
