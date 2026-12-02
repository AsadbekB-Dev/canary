/*
 * vcan_send.c - send one CAN frame on /dev/vcan0.
 *
 * Usage: vcan_send <id-hex> [byte-hex ...]
 * Example: vcan_send 0C0 1F 40     -> ID 0x0C0, 2 data bytes 0x1F 0x40
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "vcan.h"

int main(int argc, char **argv)
{
    if (argc < 2 || argc > 10) {
        fprintf(stderr, "usage: %s <id-hex> [byte-hex ...] (up to 8 bytes)\n", argv[0]);
        return 2;
    }

    vcan_frame_t f;
    memset(&f, 0, sizeof f);
    f.id  = (uint32_t)strtoul(argv[1], NULL, 16);
    f.dlc = (uint8_t)(argc - 2);
    for (int i = 0; i < f.dlc; i++) {
        f.data[i] = (uint8_t)strtoul(argv[i + 2], NULL, 16);
    }

    int fd = open(VCAN_PATH, O_WRONLY);
    if (fd == -1) {
        perror("vcan_send: open " VCAN_PATH " (is vcan running?)");
        return 1;
    }
    if (write(fd, &f, sizeof f) != (ssize_t)sizeof f) {
        perror("vcan_send: write");
        close(fd);
        return 1;
    }
    close(fd);
    return 0;
}
