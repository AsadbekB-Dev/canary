/*
 * ecu_brakes.c - simulated brake ECU (brake-by-wire controller).
 *
 * Every 10 ms it reads the brake pedal (0x100 PEDALS) and sends a brake
 * pressure command to the wheel brakes as 0x1A0 BRAKES (pressure %, brake
 * light). The wheel brakes (the vehicle model) apply whatever pressure that
 * message says.
 *
 * This is the safety-critical ECU that the real-time protections will guard.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "car.h"

int main(void)
{
    rt_apply_priority("ecu_brakes");
    int fd = open(VCAN_PATH, O_RDWR | O_NONBLOCK);
    if (fd == -1) {
        perror("ecu_brakes: open " VCAN_PATH " (is vcan running?)");
        return 1;
    }

    car_view_t view;
    memset(&view, 0, sizeof view);
    uint8_t ctr = 0;
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    rt_stats_t rt = { .name = "ecu_brakes" };

    printf("ecu_brakes: reading 0x%03X, sending 0x%03X every %d ms\n",
           ID_PEDALS, ID_BRAKES, PERIOD_BRAKES_MS);
    fflush(stdout);

    for (;;) {
        car_poll(fd, &view);

        double pressure = clampd(view.brake_pedal_pct, 0.0, 100.0);

        vcan_frame_t f;
        memset(&f, 0, sizeof f);
        f.id  = ID_BRAKES;
        f.dlc = 8;
        f.data[0] = (uint8_t)pressure;
        f.data[1] = pressure > 0.0 ? 1 : 0;   /* brake light */
        car_seal(&f, &ctr);
        if (write(fd, &f, sizeof f) != (ssize_t)sizeof f) {
            perror("ecu_brakes: write");
            return 1;
        }

        rt_sleep_until(&next, PERIOD_BRAKES_MS, &rt);
    }
}
