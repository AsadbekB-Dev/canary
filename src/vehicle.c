/*
 * vehicle.c - the physical car: simple physics plus the wheel-speed sensor.
 *
 * Every 10 ms it reads the throttle (0x0C0 ENGINE) and brake pressure
 * (0x1A0 BRAKES) from the bus, works out how the speed changes, and every
 * 20 ms reports the speed as 0x0D0 SPEED.
 *
 * Physics (speed in km/h, change per second):
 *   speed change = 0.11 x throttle%  - 0.0275 x speed  - 0.25 x brake%
 *   - throttle pushes the car forward
 *   - drag slows it more the faster it goes (27.5% throttle holds 100 km/h)
 *   - brakes slow it down (50% pressure = about 12.5 km/h per second)
 *
 * It applies whatever brake pressure the BRAKES message says, so a fake or
 * replayed BRAKES message really changes how the car moves.
 *
 * Runs at priority 90 always (it is reality, not one of the car's computers).
 *
 * It also prints the TRUE speed 5 times a second (with its own timestamp, so the
 * dashboard can place it correctly even if it arrives late), so we can compare it with what
 * the bus claims during an attack.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "car.h"

#define K_THROTTLE 0.11
#define K_DRAG     0.0275
#define K_BRAKE    0.25

int main(void)
{
    /*
     * This process is the PHYSICAL WORLD (plus the wheel-speed sensor), not car
     * software, so it always runs at the top priority: physics doesn't pause
     * just because a computer is overloaded. If a CPU attack starves the ECUs,
     * the car keeps moving on its last command, which is the real danger.
     */
    {
        struct sched_param sp = { .sched_priority = 90 };
        pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    }
    int fd = open(VCAN_PATH, O_RDWR | O_NONBLOCK);
    if (fd == -1) {
        perror("vehicle: open " VCAN_PATH " (is vcan running?)");
        return 1;
    }

    car_view_t view;
    memset(&view, 0, sizeof view);
    double speed = 0.0;                    /* the true speed */
    const double dt = PERIOD_ENGINE_MS / 1000.0;
    uint8_t ctr = 0;
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    rt_stats_t rt = { .name = "vehicle" };

    printf("vehicle: physics every %d ms, sending 0x%03X every %d ms\n",
           PERIOD_ENGINE_MS, ID_SPEED, PERIOD_SPEED_MS);
    fflush(stdout);

    for (unsigned tick = 0;; tick++) {
        car_poll(fd, &view);

        /* LIMP MODE: no ENGINE message for 100 ms (ECU frozen, crashed, or
         * quarantined by the IDS) -> the engine falls back to idle, no power.
         * Brakes still work. Real cars have the same kind of fail-safe. */
        int engine_lost = mono_s() - view.engine_seen_s > 0.1;
        double throttle_applied = engine_lost ? 0.0 : view.throttle_pct;

        double accel = K_THROTTLE * throttle_applied
                     - K_DRAG * speed
                     - K_BRAKE * view.brake_pct;
        speed = clampd(speed + accel * dt, 0.0, 250.0);

        if (tick % (PERIOD_SPEED_MS / PERIOD_ENGINE_MS) == 0) {
            vcan_frame_t f;
            memset(&f, 0, sizeof f);
            f.id  = ID_SPEED;
            f.dlc = 8;
            put_u16(&f.data[0], (uint16_t)(speed * 100.0));
            car_seal(&f, &ctr);
            if (write(fd, &f, sizeof f) != (ssize_t)sizeof f) {
                perror("vehicle: write");
                return 1;
            }
        }

        if (tick % 20 == 0) {                /* every 200 ms: the truth */
            printf("TRUE speed %6.1f km/h | throttle %3.0f%% | brakes applied %3.0f%%%s | t %.3f\n",
                   speed, throttle_applied, view.brake_pct,
                   engine_lost ? " | LIMP: engine signal lost" : "", mono_s());
            fflush(stdout);
        }

        rt_sleep_until(&next, PERIOD_ENGINE_MS, &rt);
    }
}
