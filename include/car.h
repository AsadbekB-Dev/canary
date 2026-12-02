/*
 * car.h - the simulated car's "message dictionary" and shared helpers.
 *
 * Real carmakers keep a file (called a DBC file) that says what every CAN ID
 * means and how its bytes are packed. This header is our version of that, so
 * every ECU, the monitor, the attacker and the IDS decode messages the same way.
 *
 * The car is a closed loop: every ECU reads the bus and acts on what it hears,
 * just like a real car. That is what makes CAN attacks dangerous.
 *
 *   driver (cruise) --PEDALS--> engine ECU --ENGINE (throttle)--> vehicle physics
 *                    --PEDALS--> brake ECU  --BRAKES (pressure)-->      |
 *   driver <---------------------------- SPEED <------------------------+
 *
 * Messages (all 8 bytes long):
 *   0x0C0 ENGINE  every 10 ms  bytes 0-1 RPM, byte 2 throttle %, byte 3 coolant temp + 40
 *   0x0D0 SPEED   every 20 ms  bytes 0-1 speed in 0.01 km/h (wheel-speed sensor)
 *   0x100 PEDALS  every 10 ms  byte 0 gas pedal %, byte 1 brake pedal %
 *   0x1A0 BRAKES  every 10 ms  byte 0 brake pressure command %, byte 1 brake light (0/1)
 *
 * Every message also carries, like real cars do (AUTOSAR "E2E protection"):
 *   byte 6 rolling counter 0-15, goes up by one each message
 *   byte 7 checksum over the ID and bytes 0-6
 */
#ifndef CAR_H
#define CAR_H

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "vcan.h"

#define ID_ENGINE 0x0C0
#define ID_SPEED  0x0D0
#define ID_PEDALS 0x100
#define ID_BRAKES 0x1A0

#define PERIOD_ENGINE_MS 10
#define PERIOD_SPEED_MS  20
#define PERIOD_PEDALS_MS 10
#define PERIOD_BRAKES_MS 10

#define DRIVE_CYCLE_S 60.0   /* the drive plan repeats every 60 seconds */

/* Seconds since boot, from the monotonic clock (never jumps). */
static inline double mono_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/*
 * The drive plan: the speed the driver WANTS at time t.
 *   0-15 s  speed up 0 -> 100 km/h
 *  15-35 s  cruise at 100 km/h
 *  35-50 s  slow down to a stop
 *  50-60 s  stopped
 */
static inline double drive_target_kmh(double t_s)
{
    double t = t_s - DRIVE_CYCLE_S * (double)(long)(t_s / DRIVE_CYCLE_S);
    if (t < 15.0) {
        return t / 15.0 * 100.0;
    }
    if (t < 35.0) {
        return 100.0;
    }
    if (t < 50.0) {
        return 100.0 * (1.0 - (t - 35.0) / 15.0);
    }
    return 0.0;
}

/* ---- packing helpers (big-endian, like most CAN signals) ---- */

static inline void put_u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}

static inline uint16_t get_u16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static inline double clampd(double v, double lo, double hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

/* ---- rolling counter + checksum ---- */

static inline uint8_t car_checksum(uint32_t id, const uint8_t *d)
{
    unsigned sum = id & 0xFF;
    for (int i = 0; i < 7; i++) {
        sum += d[i];
    }
    return (uint8_t)((sum & 0xFF) ^ 0xFF);
}

/* Fill in counter (byte 6) and checksum (byte 7) before sending. */
static inline void car_seal(vcan_frame_t *f, uint8_t *counter)
{
    f->data[6] = (uint8_t)(*counter & 0x0F);
    *counter = (uint8_t)((*counter + 1) & 0x0F);
    f->data[7] = car_checksum(f->id, f->data);
}

static inline int car_checksum_ok(const vcan_frame_t *f)
{
    return f->dlc == 8 && f->data[7] == car_checksum(f->id, f->data);
}

/* ---- what one ECU currently "believes" about the car ---- */

typedef struct {
    double speed_kmh;      /* from SPEED */
    double rpm;            /* from ENGINE */
    double throttle_pct;   /* from ENGINE */
    double gas_pedal_pct;  /* from PEDALS */
    double brake_pedal_pct;/* from PEDALS */
    double brake_pct;      /* from BRAKES */
    int    brake_light;    /* from BRAKES */
    unsigned long bad;     /* frames with a bad checksum */
    unsigned long unknown; /* valid frames with an ID we don't know */
    double engine_seen_s;  /* when the last ENGINE frame arrived (mono_s) */
} car_view_t;

/* Update the view with one frame. Like a real ECU, it trusts anything
 * correctly formatted: there is no way to tell who sent it. */
static inline void car_view_update(car_view_t *v, const vcan_frame_t *f)
{
    if (!car_checksum_ok(f)) {
        v->bad++;
        return;
    }
    switch (f->id) {
    case ID_ENGINE:
        v->rpm          = get_u16(&f->data[0]);
        v->throttle_pct = f->data[2];
        v->engine_seen_s = mono_s();
        break;
    case ID_SPEED:
        v->speed_kmh = get_u16(&f->data[0]) / 100.0;
        break;
    case ID_PEDALS:
        v->gas_pedal_pct   = f->data[0];
        v->brake_pedal_pct = f->data[1];
        break;
    case ID_BRAKES:
        v->brake_pct   = f->data[0];
        v->brake_light = f->data[1];
        break;
    default:
        v->unknown++;
        break;
    }
}

/*
 * Read without ever waiting: the fd is opened with O_NONBLOCK, so the bus
 * answers "nothing yet" (EAGAIN) instead of parking us.
 * (We tried adding a zero kernel timeout as an extra guard; it cancelled the
 * read before the bus could hand over the frames, so frames were lost.)
 */
static inline ssize_t bus_read_nowait(int fd, void *buf, size_t n)
{
    return read(fd, buf, n);
}

/* Read everything waiting on the bus into the view, then return. */
static inline void car_poll(int fd, car_view_t *v)
{
    vcan_frame_t buf[32];
    for (int tries = 0; tries < 16; tries++) {   /* bounded: never loop forever */
        ssize_t got = bus_read_nowait(fd, buf, sizeof buf);
        if (got <= 0) {
            return;                 /* EAGAIN: nothing more right now */
        }
        int n = (int)(got / (ssize_t)sizeof buf[0]);
        for (int i = 0; i < n; i++) {
            car_view_update(v, &buf[i]);
        }
    }
}

/* ---- timing helper for exact periodic loops ---- */

static inline void ts_add_ms(struct timespec *t, long ms)
{
    t->tv_nsec += ms * 1000000L;
    while (t->tv_nsec >= 1000000000L) {
        t->tv_nsec -= 1000000000L;
        t->tv_sec++;
    }
}

/* ---- real-time timing measurement (Part 6) ----
 *
 * Every periodic loop sleeps until an exact deadline. rt_sleep_until() also
 * measures how LATE we actually woke up. On a healthy real-time system that
 * is a few microseconds. If something steals the CPU (a CPU-hog attack), it
 * grows, and once it is longer than a whole period the ECU has MISSED a
 * deadline: a message the car needed was never sent on time.
 *
 * After a miss we restart the schedule from "now" instead of firing a burst
 * of catch-up messages (real ECUs skip missed cycles too).
 *
 * Every 2 s it prints one line, e.g.
 *   timing ecu_engine prio 10 | late avg 4.1 us | max 31.0 us | missed 0 (total 0)
 * "canary.sh timing" shows these lines for all four car processes at once.
 */
typedef struct {
    const char   *name;
    double        sum_us, max_us;
    unsigned long n, missed, total_missed;
    double        last_print;
} rt_stats_t;

static inline int my_priority(void)
{
    struct sched_param p;
    return sched_getparam(0, &p) == 0 ? p.sched_priority : -1;
}

/*
 * Real-time priority. "canary.sh up --rt" starts the car with CANARY_PRIO=70.
 * QNX priorities go 1-255; a normal (non-root) user can only reach 63, so a
 * car running at 70 sits above anything an attacker without root can reach.
 * Without --rt the car runs at QNX's default priority (10), like any app.
 */
static inline void rt_apply_priority(const char *name)
{
    const char *env = getenv("CANARY_PRIO");
    if (env == NULL || *env == '\0') {
        return;
    }
    struct sched_param sp = { .sched_priority = atoi(env) };
    int err = pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    if (err != 0) {
        fprintf(stderr, "%s: can't set priority %s: %s\n", name, env, strerror(err));
    } else {
        printf("%s: running at real-time priority %d\n", name, my_priority());
        fflush(stdout);
    }
}

static inline void rt_sleep_until(struct timespec *next, long period_ms, rt_stats_t *st)
{
    ts_add_ms(next, period_ms);
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, next, NULL);

    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    double late_us = (double)(now.tv_sec - next->tv_sec) * 1e6
                   + (double)(now.tv_nsec - next->tv_nsec) / 1e3;
    if (late_us < 0) {
        late_us = 0;
    }
    st->sum_us += late_us;
    st->n++;
    if (late_us > st->max_us) {
        st->max_us = late_us;
    }
    if (late_us >= (double)period_ms * 1000.0) {
        unsigned long skipped = (unsigned long)(late_us / ((double)period_ms * 1000.0));
        st->missed       += skipped;
        st->total_missed += skipped;
        *next = now;                          /* resync, no catch-up burst */
    }

    double t = mono_s();
    if (st->last_print == 0) {
        st->last_print = t;
    } else if (t - st->last_print >= 2.0) {
        printf("timing %-10s prio %2d | late avg %8.1f us | max %9.1f us | missed %4lu (total %lu)\n",
               st->name, my_priority(), st->n ? st->sum_us / (double)st->n : 0.0,
               st->max_us, st->missed, st->total_missed);
        fflush(stdout);
        st->sum_us = st->max_us = 0;
        st->n = st->missed = 0;
        st->last_print = t;
    }
}

#endif /* CAR_H */
