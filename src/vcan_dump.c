/*
 * vcan_dump.c - print every frame on /dev/vcan0 (like Linux's candump).
 *
 * Output: [seq] +time  pid  ID  [len]  data bytes
 */
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include "vcan.h"

int main(void)
{
    int fd = open(VCAN_PATH, O_RDONLY);
    if (fd == -1) {
        perror("vcan_dump: open " VCAN_PATH " (is vcan running?)");
        return 1;
    }

    vcan_frame_t buf[16];
    uint64_t t0 = 0;

    for (;;) {
        ssize_t got = read(fd, buf, sizeof buf);   /* blocks until frames arrive */
        if (got <= 0) {
            perror("vcan_dump: read");
            return 1;
        }
        int n = (int)(got / (ssize_t)sizeof buf[0]);
        for (int i = 0; i < n; i++) {
            const vcan_frame_t *f = &buf[i];
            if (t0 == 0) {
                t0 = f->ts_ns;
            }
            printf("[%6u] +%10.6f  pid %-8d %03X  [%u] ",
                   f->seq, (double)(f->ts_ns - t0) / 1e9, f->src_pid, f->id, f->dlc);
            for (int b = 0; b < f->dlc; b++) {
                printf(" %02X", f->data[b]);
            }
            printf("\n");
        }
        fflush(stdout);
    }
}
