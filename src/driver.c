/*
 * driver.c - the driver / cruise control.
 *
 * Every 10 ms it reads the SPEED message from the bus (the speedometer),
 * compares it with the drive plan in car.h, and decides how hard to press the
 * gas and brake pedals. It sends that as 0x100 PEDALS.
 *
 * It trusts the speed it reads, like a real cruise control or emergency-
 * braking system trusts the wheel-speed sensor. So if an attacker fakes
 * "200 km/h", the cruise control believes it and backs off: the car really
 * slows down.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "car.h"

int main(void)
{
    rt_apply_priority("driver");
    int fd = open(VCAN_PATH, O_RDWR | O_NONBLOCK);
    if (fd == -1) {
        perror("driver: open " VCAN_PATH " (is vcan running?)");
        return 1;
    }

    car_view_t view;
    memset(&view, 0, sizeof view);
    uint8_t ctr = 0;
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);
    rt_stats_t rt = { .name = "driver" };

    printf("driver: following the drive plan, sending 0x%03X every %d ms\n",
           ID_PEDALS, PERIOD_PEDALS_MS);
    fflush(stdout);

    for (;;) {
        car_poll(fd, &view);                       /* latest speed from the bus */

        double target = drive_target_kmh(mono_s());
        double err    = target - view.speed_kmh;   /* + means too slow */
        double gas    = 0.0;
        double brake  = 0.0;

        if (target < 0.5) {
            brake = 30.0;                          /* plan says stop: brake and hold */
        } else if (err > -2.0) {
            /* hold speed: a base amount for the target plus a correction */
            gas = clampd(0.25 * target + 5.0 * err, 0.0, 100.0);
        } else {
            /* more than 2 km/h too fast: off the gas, onto the brake */
            brake = clampd(5.0 * (-err - 2.0), 0.0, 80.0);
        }

        vcan_frame_t f;
        memset(&f, 0, sizeof f);
        f.id  = ID_PEDALS;
        f.dlc = 8;
        f.data[0] = (uint8_t)gas;
        f.data[1] = (uint8_t)brake;
        car_seal(&f, &ctr);
        if (write(fd, &f, sizeof f) != (ssize_t)sizeof f) {
            perror("driver: write");
            return 1;
        }

        rt_sleep_until(&next, PERIOD_PEDALS_MS, &rt);
    }
}
