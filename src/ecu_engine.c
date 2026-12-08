/*
 * ecu_engine.c - simulated engine ECU.
 *
 * Every 10 ms it reads the gas pedal (0x100 PEDALS) from the bus and sets the
 * throttle. The throttle can only change so fast, like a real electronic
 * throttle body. It reports 0x0C0 ENGINE (RPM, throttle, coolant temp).
 * RPM comes from the speed it hears on the bus.
 *
 * Timing trick: instead of "sleep 10 ms" (which slowly drifts, because the
 * work itself takes time), we sleep until an ABSOLUTE deadline that moves
 * forward exactly 10 ms each loop. That keeps the period exact over time,
 * which matters because the IDS judges messages by their timing.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "car.h"

#define THROTTLE_RATE_PCT_PER_TICK 2.0   /* max change per 10 ms (200 %/s) */
#define ROGUE_FILE "/tmp/canary_rogue"   /* written by "attacker rogue-ecu" */

/*
 * ROGUE MODE simulates this ECU's own software being hacked (a malicious
 * firmware update, or an exploit). The attacker program can't touch our
 * memory, so it leaves a note in ROGUE_FILE with an end time; while it is
 * valid, this ECU ignores the gas pedal and opens the throttle to 100%.
 * Everything else stays perfect: same process, same schedule, valid counter
 * and checksum, and the throttle still only changes 2% per tick. So none of
 * the rule-based detectors can see it; only the LEARNED model can.
 */
static int rogue_active(void)
{
    static long until = 0;
    static unsigned checks = 0;
    if (checks++ % 10 == 0) {                /* look for the note every 100 ms */
        FILE *fp = fopen(ROGUE_FILE, "r");
        until = 0;
        if (fp != NULL) {
            if (fscanf(fp, "%ld", &until) != 1) {
                until = 0;
            }
            fclose(fp);
        }
    }
    /* calendar-clock end time; ignore anything claiming over an hour (stale) */
    long left = until - (long)time(NULL);
    return left > 0 && left <= 3600;
}

int main(void)
{
    rt_apply_priority("ecu_engine");
    int fd = open(VCAN_PATH, O_RDWR | O_NONBLOCK);
    if (fd == -1) {
        perror("ecu_engine: open " VCAN_PATH " (is vcan running?)");
        return 1;
    }

    car_view_t view;
    memset(&view, 0, sizeof view);
    double throttle = 0.0;
    uint8_t ctr = 0;
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    rt_stats_t rt = { .name = "ecu_engine" };

    printf("ecu_engine: reading 0x%03X, sending 0x%03X every %d ms\n",
           ID_PEDALS, ID_ENGINE, PERIOD_ENGINE_MS);
    fflush(stdout);

    for (;;) {
        car_poll(fd, &view);

        int rogue = rogue_active();
        static int was_rogue = 0;
        if (rogue != was_rogue) {
            printf(rogue ? "ecu_engine: COMPROMISED, ignoring the pedal, throttle to 100%%\n"
                         : "ecu_engine: back to normal\n");
            fflush(stdout);
            was_rogue = rogue;
        }
        double want = rogue ? 100.0 : view.gas_pedal_pct;
        double step = clampd(want - throttle, -THROTTLE_RATE_PCT_PER_TICK, THROTTLE_RATE_PCT_PER_TICK);
        throttle = clampd(throttle + step, 0.0, 100.0);
        double rpm = clampd(800.0 + view.speed_kmh * 25.0, 0.0, 65535.0);

        vcan_frame_t f;
        memset(&f, 0, sizeof f);
        f.id  = ID_ENGINE;
        f.dlc = 8;
        put_u16(&f.data[0], (uint16_t)rpm);
        f.data[2] = (uint8_t)throttle;
        f.data[3] = 90 + 40;                  /* coolant 90 C, stored +40 */
        car_seal(&f, &ctr);
        if (write(fd, &f, sizeof f) != (ssize_t)sizeof f) {
            perror("ecu_engine: write");
            return 1;
        }

        rt_sleep_until(&next, PERIOD_ENGINE_MS, &rt);
    }
}
