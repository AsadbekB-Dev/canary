/*
 * car_monitor.c - live text dashboard for the simulated car.
 *
 * Reads every frame on /dev/vcan0, decodes the ones it knows (car.h), and
 * prints one status line about 4 times a second: what the bus SAYS about
 * speed, gas pedal, throttle, brake pressure, plus messages per second and
 * frames with bad checksums or unknown IDs.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "car.h"

int main(void)
{
    int fd = open(VCAN_PATH, O_RDONLY);
    if (fd == -1) {
        perror("car_monitor: open " VCAN_PATH " (is vcan running?)");
        return 1;
    }

    car_view_t view;
    memset(&view, 0, sizeof view);
    unsigned long frames = 0;
    double last_print = mono_s();
    vcan_frame_t buf[32];

    printf("car_monitor: watching %s (Ctrl+C to stop)\n", VCAN_PATH);

    for (;;) {
        ssize_t got = read(fd, buf, sizeof buf);   /* blocks until frames arrive */
        if (got <= 0) {
            perror("car_monitor: read");
            return 1;
        }
        int n = (int)(got / (ssize_t)sizeof buf[0]);
        for (int i = 0; i < n; i++) {
            car_view_update(&view, &buf[i]);
        }
        frames += (unsigned long)n;

        double now = mono_s();
        if (now - last_print >= 0.25) {
            double rate = frames / (now - last_print);
            printf("\rtarget %5.1f | speed %6.1f km/h | gas %3.0f%% | throttle %3.0f%% | brake %3.0f%% %s | %6.0f msg/s | bad %lu   ",
                   drive_target_kmh(now), view.speed_kmh, view.gas_pedal_pct, view.throttle_pct,
                   view.brake_pct, view.brake_light ? "[LIGHT]" : "       ", rate, view.bad);
            fflush(stdout);
            frames = 0;
            last_print = now;
        }
    }
}
