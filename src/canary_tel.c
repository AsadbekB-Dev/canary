/*
 * canary_tel.c - telemetry bridge for the CANary dashboard (Part 7).
 *
 * Runs on QNX. "t" is seconds since QNX booted (same clock the car and the
 * drive plan use). Every 100 ms it prints ONE line of JSON to stdout describing
 * the car, so the dashboard on the PC can draw it live:
 *
 *   {"t":5012.3,"bus":{"speed":98.2,"rpm":3255,"throttle":27,"gas":30,
 *    "bpedal":0,"brake":0,"light":0},"rate":350,"per_id":{"0C0":100,...}}
 *
 * It also follows the log files ("tail -f" style) and forwards every new line:
 *   {"log":"ids","line":"[  12.345] ALERT IMPOSTOR id 0x0D0 ..."}
 *   {"log":"vehicle","line":"TRUE speed  98.1 km/h | ..."}
 *   {"log":"timing","line":"timing ecu_engine prio 70 | ..."}
 *
 * It only READS the bus (like car_monitor), so it never affects the car.
 * canary.sh dash runs it over SSH and pipes the output into dash/server.py.
 */
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "car.h"

#define LOG_DIR "/tmp/canary/log/"

/* ---- following a log file ---- */

typedef struct {
    const char *path;
    const char *tag;
    int         fd;
    off_t       pos;
    char        buf[4096];
    size_t      len;
} tail_t;

static tail_t g_tails[] = {
    { LOG_DIR "ids.log",        "ids",     -1, 0, {0}, 0 },
    { LOG_DIR "vehicle.log",    "vehicle", -1, 0, {0}, 0 },
    { LOG_DIR "driver.log",     "timing",  -1, 0, {0}, 0 },
    { LOG_DIR "ecu_engine.log", "timing",  -1, 0, {0}, 0 },
    { LOG_DIR "ecu_brakes.log", "timing",  -1, 0, {0}, 0 },
};
#define N_TAILS ((int)(sizeof g_tails / sizeof g_tails[0]))

static void print_json_string(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar(c);
        } else if (c < 0x20) {
            if (c != '\r') {
                printf("\\u%04x", c);
            }
        } else {
            putchar(c);
        }
    }
    putchar('"');
}

static void emit_line(const tail_t *t, const char *line)
{
    /* vehicle.log also carries timing lines: label them as timing */
    const char *tag = t->tag;
    if (strncmp(line, "timing", 6) == 0) {
        tag = "timing";
    } else if (strcmp(tag, "timing") == 0) {
        return;                     /* other lines from ECU logs: not needed */
    }
    printf("{\"log\":\"%s\",\"line\":", tag);
    print_json_string(line);
    printf("}\n");
}

static void tail_poll(tail_t *t, int first_open)
{
    struct stat st;
    if (t->fd == -1) {
        t->fd = open(t->path, O_RDONLY);
        if (t->fd == -1) {
            return;                 /* not there yet (e.g. IDS not started) */
        }
        /* on our first look, skip old history (except the IDS log: it is new each
         * IDS run and its first line says whether blocking is on) */
        int skip = first_open && strcmp(t->tag, "ids") != 0;
        t->pos = (skip && fstat(t->fd, &st) == 0) ? st.st_size : 0;
        t->len = 0;
    }
    if (stat(t->path, &st) == -1) {
        close(t->fd);
        t->fd = -1;
        return;
    }
    if (st.st_size < t->pos) {      /* file was recreated by "canary.sh up" */
        close(t->fd);
        t->fd = open(t->path, O_RDONLY);
        t->pos = 0;
        t->len = 0;
        if (t->fd == -1) {
            return;
        }
    }
    for (int rounds = 0; rounds < 8 && st.st_size > t->pos; rounds++) {
        size_t room = sizeof t->buf - 1 - t->len;
        if (room == 0) {            /* absurdly long line: drop it */
            t->len = 0;
            room = sizeof t->buf - 1;
        }
        ssize_t got = pread(t->fd, t->buf + t->len, room, t->pos);
        if (got <= 0) {
            break;
        }
        t->pos += got;
        t->len += (size_t)got;
        t->buf[t->len] = '\0';

        char *start = t->buf;
        char *nl;
        while ((nl = strchr(start, '\n')) != NULL) {
            *nl = '\0';
            if (*start) {
                emit_line(t, start);
            }
            start = nl + 1;
        }
        t->len = strlen(start);
        memmove(t->buf, start, t->len + 1);
    }
}

/* ---- main loop ---- */

int main(void)
{
    /* above anything a normal user can reach (63), so it keeps sampling during
     * a CPU attack; the data may still arrive late because SSH runs at 10 */
    {
        struct sched_param sp = { .sched_priority = 66 };
        pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    }
    int fd = open(VCAN_PATH, O_RDONLY | O_NONBLOCK);
    if (fd == -1) {
        perror("canary_tel: open " VCAN_PATH " (is the car running?)");
        return 1;
    }

    static const uint32_t ids[4] = { ID_ENGINE, ID_SPEED, ID_PEDALS, ID_BRAKES };
    car_view_t view;
    memset(&view, 0, sizeof view);
    unsigned long count_id[5] = {0};   /* 4 known IDs + "other" */
    unsigned long count_all = 0;
    vcan_frame_t buf[64];

    double t0 = mono_s();
    double win_start = t0;
    struct timespec next;
    clock_gettime(CLOCK_MONOTONIC, &next);

    for (int i = 0; i < N_TAILS; i++) {
        tail_poll(&g_tails[i], 1);
    }

    for (;;) {
        /* drain the bus (bounded, so a flood can't trap us here) */
        if (fd == -1) {               /* car restarted: reconnect to the new bus */
            fd = open(VCAN_PATH, O_RDONLY | O_NONBLOCK);
            if (fd != -1) {
                memset(&view, 0, sizeof view);
            }
        }
        for (int tries = 0; fd != -1 && tries < 64; tries++) {
            ssize_t got = read(fd, buf, sizeof buf);
            if (got == -1 && errno != EAGAIN) {
                close(fd);            /* bus went away ("canary.sh up" restarts it) */
                fd = -1;
                break;
            }
            if (got <= 0) {
                break;
            }
            int n = (int)(got / (ssize_t)sizeof buf[0]);
            for (int i = 0; i < n; i++) {
                car_view_update(&view, &buf[i]);
                int k = 4;
                for (int j = 0; j < 4; j++) {
                    if (buf[i].id == ids[j]) {
                        k = j;
                    }
                }
                count_id[k]++;
                count_all++;
            }
        }

        for (int i = 0; i < N_TAILS; i++) {
            tail_poll(&g_tails[i], 0);
        }

        double now = mono_s();
        double win = now - win_start;
        if (win <= 0) {
            win = 0.1;
        }
        printf("{\"t\":%.2f,\"target\":%.1f,\"bus\":{\"speed\":%.1f,\"rpm\":%.0f,\"throttle\":%.0f,"
               "\"gas\":%.0f,\"bpedal\":%.0f,\"brake\":%.0f,\"light\":%d},"
               "\"rate\":%.0f,\"per_id\":{\"0C0\":%.0f,\"0D0\":%.0f,\"100\":%.0f,"
               "\"1A0\":%.0f,\"other\":%.0f}}\n",
               now, drive_target_kmh(now), view.speed_kmh, view.rpm, view.throttle_pct,
               view.gas_pedal_pct, view.brake_pedal_pct, view.brake_pct, view.brake_light,
               count_all / win, count_id[0] / win, count_id[1] / win,
               count_id[2] / win, count_id[3] / win, count_id[4] / win);
        fflush(stdout);
        memset(count_id, 0, sizeof count_id);
        count_all = 0;
        win_start = now;

        ts_add_ms(&next, 100);
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &next, NULL);
        struct timespec n2;           /* if we fell far behind, don't burst */
        clock_gettime(CLOCK_MONOTONIC, &n2);
        if (n2.tv_sec > next.tv_sec + 1) {
            next = n2;
        }
    }
}
