#!/usr/bin/env bash
# canary.sh - build, deploy and run CANary on the QNX emulator, from Ubuntu.
#
#   ./canary.sh deploy            build everything, stop the old car, copy the new build
#   ./canary.sh up [--rt]         (re)start the car: vcan, driver, engine, brakes, vehicle
#                                 --rt = car runs at real-time priority 70 (above any normal user)
#   ./canary.sh down              stop everything
#   ./canary.sh mon               live car monitor (Ctrl+C to leave; the car keeps running)
#   ./canary.sh truth             follow the vehicle's TRUE speed log (Ctrl+C to leave)
#   ./canary.sh ids [--no-block] [--rt] [--retrain]  run the CANary IDS live (--rt = priority 65,
#                                 --retrain = ignore the saved LEARNED model and train again)
#   ./canary.sh dash              live dashboard: open http://localhost:8080 in your browser
#   ./canary.sh timing            every 2 s: how late each car process wakes up + missed deadlines
#   ./canary.sh buslog            follow the bus log (shows QUARANTINE events)
#   ./canary.sh attack ARGS...    run the attacker as the normal user, e.g. attack spoof speed 40
#                                 or: attack hog 10   (CPU hog, no CAN frames)
#                                 or: attack rogue-ecu 10   (hacked engine ECU)
#   ./canary.sh status            which programs are running + the last lines of each log
#   ./canary.sh sh                open a root shell on QNX
#
# Needs: QEMU running, and SSH keys set up for qnxuser and root (see the setup notes).
set -u
cd "$(dirname "$0")"

QEMU_DIR="$HOME/qnx800/images/qemu/qemu"
PROGS="vcan vcan_send vcan_dump driver ecu_engine ecu_brakes vehicle car_monitor attacker canary_ids canary_tel"
CAR="vcan driver ecu_engine ecu_brakes vehicle"
DIR=/tmp/canary
SSH_OPTS="-o StrictHostKeyChecking=accept-new -o ConnectTimeout=5"

# shellcheck disable=SC1090
source "$HOME/qnx800/qnxsdp-env.sh" >/dev/null

find_ip() {
    (cd "$QEMU_DIR" && mkqnximage --getip 2>/dev/null) | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | head -1
}

IP="${CANARY_IP:-$(find_ip)}"
if [ -z "$IP" ]; then
    echo "canary: can't find QNX's IP address. Is QEMU running (mkqnximage --run)?"
    exit 1
fi

as_root() { ssh $SSH_OPTS "root@$IP" "$@"; }
as_user() { ssh $SSH_OPTS "qnxuser@$IP" "$@"; }

do_build() {
    mkdir -p build
    for p in $PROGS; do
        echo "build: $p"
        qcc -Vgcc_ntox86_64 -Wall -Wextra -O2 -Iinclude -o "build/$p" "src/$p.c" -lm || {
            echo "canary: build FAILED on $p (see the errors above)"
            exit 1
        }
    done
}

do_down() {
    # slay stops every copy of each program, so leftovers never pile up
    as_root "for p in attacker car_monitor canary_ids $CAR; do slay -f \$p >/dev/null 2>&1; done; true"
    echo "canary: everything stopped"
}

do_up() {
    local PRIO=""
    if [ "${1:-}" = "--rt" ]; then PRIO="CANARY_PRIO=70"; fi
    do_down
    # clear any leftover rogue-ecu note, so a restarted car never starts "hacked"
    as_root "rm -f /tmp/canary_rogue; true"
    # nohup + no terminal input/output, so the car keeps running after SSH disconnects
    as_root "mkdir -p $DIR/log && cd $DIR &&
        N=\$(command -v nohup || true)
        \$N ./vcan < /dev/null > log/vcan.log 2>&1 &
        sleep 1
        for p in driver ecu_engine ecu_brakes vehicle; do $PRIO \$N ./\$p < /dev/null > log/\$p.log 2>&1 & done
        sleep 1; true"
    if [ -n "$PRIO" ]; then echo "canary: car started at REAL-TIME priority 70"; else echo "canary: car started at normal priority (10)"; fi
    do_status
}

do_status() {
    as_root "echo '--- running ---';
        pidin | grep -E 'vcan|driver|ecu_|vehicle|car_monitor|attacker|canary_ids' | grep -v grep;
        for f in $DIR/log/*.log; do [ -f \$f ] && { echo \"--- \$f ---\"; tail -n 2 \$f; }; done; true"
}

cmd="${1:-help}"
shift || true

case "$cmd" in
    deploy)
        do_build
        do_down
        as_root "slay -f canary_tel >/dev/null 2>&1; true"
        # copy into a staging folder, then rename into place: renaming works even
        # if an old copy is still shutting down (overwriting it can fail with
        # "text file busy", which left old programs running before)
        as_root "mkdir -p $DIR/log $DIR/.new && rm -f $DIR/.new/*"
        if ! scp $SSH_OPTS -q build/* "root@$IP:$DIR/.new/"; then
            echo "canary: copy to QNX FAILED"; exit 1
        fi
        as_root "cd $DIR && for f in .new/*; do mv -f \$f .; done"
        # verify: every program on QNX must match the size of the fresh build
        bad=0
        for p in $PROGS; do
            want=$(stat -c %s "build/$p")
            have=$(as_root "ls -l $DIR/$p" | awk '{print $5}')
            if [ "$want" != "$have" ]; then echo "canary: $p did NOT update (QNX has $have bytes, build is $want)"; bad=1; fi
        done
        [ $bad = 0 ] && echo "canary: deployed to $IP:$DIR (all $(echo $PROGS | wc -w) programs verified)"
        ;;
    up)      do_up "$@" ;;
    down)    do_down ;;
    status)  do_status ;;
    mon)     ssh -t $SSH_OPTS "root@$IP" "$DIR/car_monitor" ;;
    truth)   ssh -t $SSH_OPTS "root@$IP" "tail -f $DIR/log/vehicle.log" ;;
    ids)
        IDS_PRIO=""; IDS_ARGS=""
        for a in "$@"; do
            if [ "$a" = "--rt" ]; then IDS_PRIO="CANARY_PRIO=65"; else IDS_ARGS="$IDS_ARGS $a"; fi
        done
        # output also goes to log/ids.log so the dashboard can show it
        ssh -t $SSH_OPTS "root@$IP" "cd $DIR && if command -v tee >/dev/null 2>&1; then
            $IDS_PRIO ./canary_ids $IDS_ARGS 2>&1 | tee log/ids.log;
            else echo 'canary: no tee on QNX, dashboard will not see IDS alerts'; $IDS_PRIO ./canary_ids $IDS_ARGS; fi" ;;
    dash)
        echo "canary: dashboard at http://localhost:${CANARY_DASH_PORT:-8080} (Ctrl+C to stop)"
        ssh $SSH_OPTS "root@$IP" "$DIR/canary_tel" | python3 dash/server.py ;;
    timing)
        ssh -t $SSH_OPTS "root@$IP" "while true; do echo '--- '\$(date +%T)' ---';
            for p in driver ecu_engine ecu_brakes vehicle; do grep '^timing' $DIR/log/\$p.log | tail -n 1; done;
            sleep 2; done" ;;
    buslog)  ssh -t $SSH_OPTS "root@$IP" "tail -f $DIR/log/vcan.log" ;;
    attack)  ssh -t $SSH_OPTS "qnxuser@$IP" "$DIR/attacker $*" ;;
    sh)      ssh -t $SSH_OPTS "root@$IP" ;;
    *)
        sed -n '2,22p' "$0"
        ;;
esac
