#!/usr/bin/env bash
# Battery drain per hour of scanning, against an idle baseline.
#   eval/run_battery.sh scan 60   then UNPLUG the phone (USB charges it)
#   eval/run_battery.sh idle 60   same conditions, radio idle
#   eval/run_battery.sh plan idle:60,scan:60,idle:60,scan:60
#                                  back to back, e.g. overnight; each step is
#                                  logged as battery-plan-<time>-<n>-<mode>
# Afterwards, plug in and:  eval/run_battery.sh pull
# Uses wireless debugging if you want to start it without a cable.
set -euo pipefail
export MSYS_NO_PATHCONV=1  # Git Bash: do not rewrite /data/... phone paths
cd "$(dirname "$0")"
case "${1:?scan|idle|meet|plan|pull}" in
  pull) mkdir -p results/phone && adb pull /sdcard/Android/data/org.sakshi.app/files/eval/. results/phone/ ;;
  plan) adb shell am start-foreground-service -n org.sakshi.app/.eval.EvalService \
       --es plan "${2:?e.g. idle:60,scan:60}" --es run "battery-plan-$(date -u +%Y%m%dT%H%MZ)"
     echo "started; unplug the phone now and lock it." ;;
  *) adb shell am start-foreground-service -n org.sakshi.app/.eval.EvalService \
       --es mode "$1" --ei minutes "${2:-60}" --es run "battery-$1-$(date -u +%Y%m%dT%H%MZ)"
     echo "started; unplug the phone now. The 'plugged' column records whether it was." ;;
esac
