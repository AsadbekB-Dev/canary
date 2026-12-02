/*
 * canary_ids.c - the CANary intrusion detection system (v1: detect + report).
 *
 * Reads every frame on /dev/vcan0 and runs several detectors at once.
 * Most of them only use what a real CAN bus gives you (ID, data, timing),
 * so they would work in a real car:
 *
 *   UNKNOWN   ID not in the car's message dictionary (car.h)  -> flood
 *   CHECKSUM  bad checksum byte                                -> sloppy injection, flood
 *   RATE      an ID arrives much more often than its schedule  -> spoof, flood
 *   COUNTER   rolling counter doesn't go up by exactly one     -> spoof, replay
 *   PHYSICS   speed jumps faster than any car can accelerate   -> speed spoof
 *   CONSIST   brake pressure doesn't match the brake pedal     -> brake spoof, replay
 *
 * One detector uses the extra knowledge our bus provides (like a secure
 * gateway that knows which port a frame came from):
 *
 *   IMPOSTOR  a known ID sent by a different process than the one that
 *             normally sends it (learned in the first 2 seconds)
 *
 * v2: RESPONSE. When IMPOSTOR or UNKNOWN pins a frame on a specific process,
 * the IDS tells the bus to quarantine that process (devctl DCMD_VCAN_BLOCK).
 * From then on the bus silently drops everything it sends. Only those two
 * detectors trigger a block, because they name the actual sender. The others
 * (RATE, COUNTER, PHYSICS...) only say "this message is under attack", and can
 * point at the real ECU by mistake, so they alert but never block.
 * Run with --no-block to detect only (for before/after comparisons).
 *
 * v3: LEARNED (include/learned.h). An on-device machine-learning detector:
 * it trains two small models of how this car behaves during the first full
 * drive cycle (60 s), then flags frames that don't fit, which catches a
 * hacked ECU that every rule above misses. It blocks the sender only when the
 * engine delivers more power than the driver asked for.
 * Run with --retrain to ignore the saved model and learn again.
 *
 * Alerts are rate-limited (one line per detector per ID every 0.5 s, with a
 * count), and a heartbeat line every 2 s says the bus is normal when it is.
 */
#include <errno.h>
#include <fcntl.h>
#include <devctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "car.h"
#include "learned.h"

#define MODEL_PATH "/tmp/canary/model.txt"

#define LEARN_S         2.0     /* learn normal senders for this long */
#define RATE_WINDOW_MS  200     /* measure each ID's rate over this window */
#define ALERT_GAP_S     0.5     /* min gap between repeated alert lines */
#define MAX_SPEED_STEP  3.0     /* km/h between two SPEED frames (20 ms) */
#define BRAKE_TOLERANCE 15.0    /* % difference allowed between pedal and pressure */
#define CONSIST_FRAMES  3       /* mismatches in a row before alerting */

enum { D_UNKNOWN, D_CHECKSUM, D_RATE, D_COUNTER, D_PHYSICS, D_CONSIST, D_IMPOSTOR, D_LEARNED, D_COUNT };

static const char *DET_NAME[D_COUNT] = {
    "UNKNOWN", "CHECKSUM", "RATE", "COUNTER", "PHYSICS", "CONSIST", "IMPOSTOR", "LEARNED"
};

static learned_t g_learned;      /* big (training samples): keep it off the stack */

typedef struct {
    uint32_t    id;
    const char *name;
    int         period_ms;
    int32_t     owner_pid;           /* learned normal sender, 0 = not yet */
    int         last_ctr;            /* last rolling counter seen, -1 = none */
    uint64_t    win_start_ns;        /* rate window */
    unsigned    win_count;
} id_state_t;

static id_state_t g_ids[] = {
    { ID_ENGINE, "ENGINE", PERIOD_ENGINE_MS, 0, -1, 0, 0 },
    { ID_SPEED,  "SPEED",  PERIOD_SPEED_MS,  0, -1, 0, 0 },
    { ID_PEDALS, "PEDALS", PERIOD_PEDALS_MS, 0, -1, 0, 0 },
    { ID_BRAKES, "BRAKES", PERIOD_BRAKES_MS, 0, -1, 0, 0 },
};
#define N_IDS ((int)(sizeof g_ids / sizeof g_ids[0]))

/* Alert throttling: one slot per (detector, id-slot); slot N_IDS = unknown IDs */
static double        g_last_alert[D_COUNT][N_IDS + 1];
static unsigned long g_pending[D_COUNT][N_IDS + 1];
static unsigned long g_total[D_COUNT];
static double        g_t0;
static double        g_last_any_alert;
static int           g_fd;
static int           g_block = 1;         /* 0 with --no-block */

/* Processes we quarantined */
#define MAX_Q 16
static struct {
    int32_t       pid;
    double        first_alert;   /* when we first saw it misbehave */
    double        blocked_at;
    unsigned long seen_before;   /* bad frames that reached the bus before the block */
} g_q[MAX_Q];
static int g_nq;

static int quarantined_idx(int32_t pid)
{
    for (int i = 0; i < g_nq; i++) {
        if (g_q[i].pid == pid) {
            return i;
        }
    }
    return -1;
}

/* A bad frame from `pid` was caught by a detector that names the sender. */
static void respond(int32_t pid, const char *why)
{
    if (!g_block || pid <= 0 || g_nq >= MAX_Q) {
        return;
    }
    int i = quarantined_idx(pid);
    if (i >= 0) {
        g_q[i].seen_before++;   /* frames already in flight when we blocked */
        return;
    }
    vcan_block_t req;
    memset(&req, 0, sizeof req);
    req.pid = pid;
    double t = mono_s();
    int err = devctl(g_fd, DCMD_VCAN_BLOCK, &req, sizeof req, NULL);
    if (err != EOK) {
        printf("[%8.3f] BLOCK    FAILED for pid %d: %s\n", t - g_t0, pid, strerror(err));
        fflush(stdout);
        return;
    }
    g_q[g_nq].pid = pid;
    g_q[g_nq].first_alert = t;
    g_q[g_nq].blocked_at = mono_s();
    g_q[g_nq].seen_before = 1;
    g_nq++;
    printf("[%8.3f] BLOCK    pid %d QUARANTINED at the bus (%s), %.2f ms after detection\n",
           t - g_t0, pid, why, (g_q[g_nq - 1].blocked_at - t) * 1000.0);
    fflush(stdout);
}

static id_state_t *find_id(uint32_t id, int *slot)
{
    for (int i = 0; i < N_IDS; i++) {
        if (g_ids[i].id == id) {
            *slot = i;
            return &g_ids[i];
        }
    }
    *slot = N_IDS;
    return NULL;
}

static void alert(int det, int slot, const vcan_frame_t *f, const char *detail)
{
    double now = mono_s();
    g_total[det]++;
    g_pending[det][slot]++;
    g_last_any_alert = now;
    if (now - g_last_alert[det][slot] < ALERT_GAP_S) {
        return;                      /* already reported recently: just count */
    }
    printf("[%8.3f] ALERT %-8s id 0x%03X  pid %-8d %s  (x%lu)\n",
           now - g_t0, DET_NAME[det], f->id, f->src_pid, detail, g_pending[det][slot]);
    fflush(stdout);
    g_last_alert[det][slot] = now;
    g_pending[det][slot] = 0;
}

int main(int argc, char **argv)
{
    rt_apply_priority("canary_ids");
    int retrain = 0;
    for (int a = 1; a < argc; a++) {
        if (strcmp(argv[a], "--no-block") == 0) {
            g_block = 0;
        } else if (strcmp(argv[a], "--retrain") == 0) {
            retrain = 1;
        }
    }
    int fd = open(VCAN_PATH, O_RDONLY);
    if (fd == -1) {
        perror("canary_ids: open " VCAN_PATH " (is vcan running?)");
        return 1;
    }

    g_fd = fd;
    if (g_block) {
        int err = devctl(fd, DCMD_VCAN_CLEAR, NULL, 0, NULL);
        if (err != EOK) {
            printf("canary_ids: can't use quarantine (%s), running detect-only. Run as root?\n",
                   strerror(err));
            g_block = 0;
        }
    }

    g_t0 = mono_s();
    double last_beat = g_t0;
    unsigned long frames_since_beat = 0;
    double last_speed = -1.0;
    double last_brake_pedal = 0.0;
    int consist_bad = 0;
    char detail[128];
    vcan_frame_t buf[32];

    printf("canary_ids: watching %s, learning normal senders for %.0f s... (%s)\n",
           VCAN_PATH, LEARN_S, g_block ? "detect + BLOCK" : "detect only");

    learned_init(&g_learned, LEARN_S);
    int model_was_ready = 0;
    if (!retrain && learned_load(&g_learned, MODEL_PATH) == 0) {
        printf("canary_ids: LEARNED model loaded from %s (use --retrain to learn again)\n", MODEL_PATH);
        learned_describe(&g_learned, stdout);
        model_was_ready = 1;
    } else {
        printf("canary_ids: LEARNED training on normal driving for %.0f s (one full drive cycle)...\n",
               LM_TRAIN_S);
    }
    double last_progress = 0;
    fflush(stdout);

    for (;;) {
        ssize_t got = read(fd, buf, sizeof buf);
        if (got <= 0) {
            perror("canary_ids: read");
            return 1;
        }
        int n = (int)(got / (ssize_t)sizeof buf[0]);
        double now = mono_s();
        int learning = (now - g_t0) < LEARN_S;
        frames_since_beat += (unsigned long)n;

        for (int i = 0; i < n; i++) {
            const vcan_frame_t *f = &buf[i];
            int slot;
            id_state_t *s = find_id(f->id, &slot);

            /* UNKNOWN: not in the dictionary at all */
            if (s == NULL) {
                snprintf(detail, sizeof detail, "ID not in the car's dictionary");
                alert(D_UNKNOWN, slot, f, detail);
                respond(f->src_pid, "sent IDs the car doesn't use");
                continue;
            }

            /* CHECKSUM */
            if (!car_checksum_ok(f)) {
                snprintf(detail, sizeof detail, "bad checksum");
                alert(D_CHECKSUM, slot, f, detail);
                continue;
            }

            /* LEARNED: does this frame fit the model of how this car behaves?
             * (frames from quarantined processes never reach us: the bus drops them) */
            {
                int v = learned_on_frame(&g_learned, f, detail, sizeof detail);
                if (!model_was_ready && g_learned.trained) {
                    model_was_ready = 1;
                    printf("[%8.3f] learn    LEARNED model ready after %.0f s of normal driving:\n",
                           now - g_t0, LM_TRAIN_S);
                    learned_describe(&g_learned, stdout);
                    if (learned_save(&g_learned, MODEL_PATH) == 0) {
                        printf("[%8.3f] learn    model saved to %s\n", now - g_t0, MODEL_PATH);
                    }
                    fflush(stdout);
                }
                if (v != 0) {
                    alert(D_LEARNED, slot, f, detail);
                    if (v == 1 && learned_should_block(&g_learned)) {
                        respond(f->src_pid, "engine ECU over-delivering vs the learned model");
                    }
                }
            }

            /* IMPOSTOR: learn the normal sender, then flag anyone else */
            if (s->owner_pid == 0 && learning) {
                s->owner_pid = f->src_pid;
            } else if (s->owner_pid != 0 && f->src_pid != s->owner_pid) {
                snprintf(detail, sizeof detail, "%s normally comes from pid %d",
                         s->name, s->owner_pid);
                alert(D_IMPOSTOR, slot, f, detail);
                respond(f->src_pid, "impersonating a car ECU");
            }

            /* RATE: count frames per window, compare with the schedule */
            if (f->ts_ns - s->win_start_ns >= (uint64_t)RATE_WINDOW_MS * 1000000ull) {
                s->win_start_ns = f->ts_ns;
                s->win_count = 0;
            }
            s->win_count++;
            unsigned expected = (unsigned)(RATE_WINDOW_MS / s->period_ms);
            if (!learning && s->win_count > expected + expected / 2 + 2) {
                snprintf(detail, sizeof detail, "%s: %u frames in %d ms (expected ~%u)",
                         s->name, s->win_count, RATE_WINDOW_MS, expected);
                alert(D_RATE, slot, f, detail);
            }

            /* COUNTER: must go up by exactly one (mod 16) */
            int ctr = f->data[6] & 0x0F;
            if (s->last_ctr >= 0 && ctr != ((s->last_ctr + 1) & 0x0F) && !learning) {
                snprintf(detail, sizeof detail, "%s counter jumped %d -> %d",
                         s->name, s->last_ctr, ctr);
                alert(D_COUNTER, slot, f, detail);
            }
            s->last_ctr = ctr;

            /* PHYSICS: speed can't jump faster than a car accelerates */
            if (f->id == ID_SPEED) {
                double v = get_u16(&f->data[0]) / 100.0;
                if (last_speed >= 0.0 && !learning &&
                    (v - last_speed > MAX_SPEED_STEP || last_speed - v > MAX_SPEED_STEP)) {
                    snprintf(detail, sizeof detail, "speed jumped %.1f -> %.1f km/h in one frame",
                             last_speed, v);
                    alert(D_PHYSICS, slot, f, detail);
                }
                last_speed = v;
            }

            /* CONSIST: brake pressure must follow the brake pedal */
            if (f->id == ID_PEDALS) {
                last_brake_pedal = f->data[1];
            } else if (f->id == ID_BRAKES) {
                double pressure = f->data[0];
                if (pressure - last_brake_pedal > BRAKE_TOLERANCE ||
                    last_brake_pedal - pressure > BRAKE_TOLERANCE) {
                    if (++consist_bad >= CONSIST_FRAMES && !learning) {
                        snprintf(detail, sizeof detail, "brake pressure %.0f%% but pedal %.0f%%",
                                 pressure, last_brake_pedal);
                        alert(D_CONSIST, slot, f, detail);
                    }
                } else {
                    consist_bad = 0;
                }
            }
        }

        /* LEARNED training progress every 10 s */
        if (!g_learned.trained) {
            double prog = learned_progress(&g_learned, (double)buf[n - 1].ts_ns / 1e9);
            if (prog - last_progress >= 10.0 || (prog > 0 && last_progress == 0)) {
                printf("[%8.3f] learn    LEARNED training %.0f/%.0f s\n", now - g_t0, prog, LM_TRAIN_S);
                fflush(stdout);
                last_progress = prog;
            }
        }

        /* heartbeat every 2 s */
        if (now - last_beat >= 2.0) {
            double rate = frames_since_beat / (now - last_beat);
            if (learning) {
                /* still learning: say nothing */
            } else if (now - g_last_any_alert >= 2.0) {
                printf("[%8.3f] ok       bus normal, %.0f msg/s", now - g_t0, rate);
                for (int q = 0; q < g_nq; q++) {
                    vcan_block_t req;
                    memset(&req, 0, sizeof req);
                    req.pid = g_q[q].pid;
                    if (devctl(fd, DCMD_VCAN_QUERY, &req, sizeof req, NULL) == EOK) {
                        printf(" | pid %d quarantined: %llu frames dropped, %lu got through",
                               g_q[q].pid, (unsigned long long)req.dropped, g_q[q].seen_before);
                    }
                }
                printf("\n");
            } else {
                printf("[%8.3f] ATTACK   %.0f msg/s | totals:", now - g_t0, rate);
                for (int d = 0; d < D_COUNT; d++) {
                    if (g_total[d]) {
                        printf(" %s %lu", DET_NAME[d], g_total[d]);
                    }
                }
                printf("\n");
            }
            fflush(stdout);
            last_beat = now;
            frames_since_beat = 0;
        }
    }
}
