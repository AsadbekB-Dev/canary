/*
 * learned_sim.c - tests the LEARNED detector on a PC, with a simulated car.
 *
 * Same driver / engine ECU / brake ECU / physics formulas as the real QNX
 * programs, run in 10 ms steps, feeding frames to learned.h exactly as the
 * IDS would. Then it runs scenarios and reports false alarms and detections.
 *
 *   gcc -O2 -Iinclude -I<stub dir> test/learned_sim.c -lm -o learned_sim && ./learned_sim
 */
#include <stdio.h>
#include <stdlib.h>
#include "car.h"
#include "learned.h"

static learned_t L;
static double T;                 /* sim time, s (also the "since boot" clock) */
static uint8_t c_eng, c_spd, c_ped, c_brk;
static double speed;             /* true speed */
static double throttle_state;    /* engine ECU internal throttle */
static car_view_t v_drv, v_eng, v_brk, v_veh;
static double veh_last_engine;   /* vehicle: last ENGINE frame time */
static int frozen_ecus;          /* CPU hog: driver/engine/brakes don't run */
static int rogue;                /* engine ECU compromised */
static int engine_blocked;       /* IDS quarantined the engine ECU */
static int spoof;                /* fake SPEED 200 every 10 ms */
static int replay;               /* replay braking BRAKES frames */
static int block_enabled;
static long n_drive, n_phys;     /* alarms */
static double first_drive, first_phys;
static uint32_t seq;

static void deliver(vcan_frame_t *f, int from_engine)
{
    if (from_engine && engine_blocked) {
        return;                              /* quarantined: dropped */
    }
    f->ts_ns = (uint64_t)((T + (rand() % 1000) * 1e-6) * 1e9);  /* <=1 ms jitter */
    f->seq = seq++;
    car_view_update(&v_drv, f);
    car_view_update(&v_eng, f);
    car_view_update(&v_brk, f);
    car_view_update(&v_veh, f);
    if (f->id == ID_ENGINE && car_checksum_ok(f)) {
        veh_last_engine = T;
    }
    char d[160];
    int r = learned_on_frame(&L, f, d, sizeof d);
    if (r == 1) {
        if (!n_drive) first_drive = T;
        n_drive++;
        if (block_enabled && from_engine && L.drive.filt > 0) {   /* more power than asked */
            engine_blocked = 1;
        }
    } else if (r == 2) {
        if (!n_phys) first_phys = T;
        n_phys++;
    }
}

static void mkframe(vcan_frame_t *f, uint32_t id)
{
    memset(f, 0, sizeof *f);
    f->id = id;
    f->dlc = 8;
}

static void run_driver(void)
{
    double target = drive_target_kmh(T);
    double err = target - v_drv.speed_kmh, gas = 0, brake = 0;
    if (target < 0.5) {
        brake = 30.0;
    } else if (err > -2.0) {
        gas = clampd(0.25 * target + 5.0 * err, 0.0, 100.0);
    } else {
        brake = clampd(5.0 * (-err - 2.0), 0.0, 80.0);
    }
    vcan_frame_t f; mkframe(&f, ID_PEDALS);
    f.data[0] = (uint8_t)gas; f.data[1] = (uint8_t)brake;
    car_seal(&f, &c_ped); deliver(&f, 0);
}

static void run_engine(void)
{
    double want = rogue ? 100.0 : v_eng.gas_pedal_pct;
    double step = clampd(want - throttle_state, -2.0, 2.0);
    throttle_state = clampd(throttle_state + step, 0.0, 100.0);
    double rpm = clampd(800.0 + v_eng.speed_kmh * 25.0, 0.0, 65535.0);
    vcan_frame_t f; mkframe(&f, ID_ENGINE);
    put_u16(&f.data[0], (uint16_t)rpm);
    f.data[2] = (uint8_t)throttle_state; f.data[3] = 130;
    car_seal(&f, &c_eng); deliver(&f, 1);
}

static void run_brakes(void)
{
    double p = clampd(v_brk.brake_pedal_pct, 0.0, 100.0);
    vcan_frame_t f; mkframe(&f, ID_BRAKES);
    f.data[0] = (uint8_t)p; f.data[1] = p > 0;
    car_seal(&f, &c_brk); deliver(&f, 0);
}

static void run_vehicle(long tick)
{
    double thr = (T - veh_last_engine > 0.1) ? 0.0 : v_veh.throttle_pct;   /* limp */
    double accel = 0.11 * thr - 0.0275 * speed - 0.25 * v_veh.brake_pct;
    speed = clampd(speed + accel * 0.01, 0.0, 250.0);
    if (tick % 2 == 0) {
        vcan_frame_t f; mkframe(&f, ID_SPEED);
        put_u16(&f.data[0], (uint16_t)(speed * 100.0));
        car_seal(&f, &c_spd); deliver(&f, 0);
    }
}

static uint8_t fake_ctr;
static vcan_frame_t rec[1000];
static int nrec, rec_i;

static void step(long tick)
{
    T = 1000.0 + tick * 0.01;               /* "boot" offset like a real system */
    int order[4] = { 0, 1, 2, 3 };
    for (int i = 3; i > 0; i--) {           /* processes run in random order */
        int j = rand() % (i + 1), t = order[i]; order[i] = order[j]; order[j] = t;
    }
    for (int k = 0; k < 4; k++) {
        switch (order[k]) {
        case 0: if (!frozen_ecus) run_driver(); break;
        case 1: if (!frozen_ecus) run_engine(); break;
        case 2: if (!frozen_ecus) run_brakes(); break;
        case 3: run_vehicle(tick); break;
        }
    }
    if (spoof) {
        vcan_frame_t f; mkframe(&f, ID_SPEED);
        put_u16(&f.data[0], 20000); car_seal(&f, &fake_ctr); deliver(&f, 0);
    }
    if (replay && nrec) {
        vcan_frame_t f = rec[rec_i++ % nrec]; deliver(&f, 0);
    }
}

static long now_tick;
static void run_until(double t_end)
{
    while (1000.0 + now_tick * 0.01 < t_end) {
        step(now_tick++);
    }
}

static void report(const char *what, double t_attack)
{
    printf("  %-34s drivetrain alarms %6ld", what, n_drive);
    if (n_drive) printf(" (first +%.0f ms)", (first_drive - t_attack) * 1000);
    printf(" | physics alarms %6ld", n_phys);
    if (n_phys) printf(" (first +%.0f ms)", (first_phys - t_attack) * 1000);
    printf("\n");
    n_drive = n_phys = 0;
}

int main(int argc, char **argv)
{
    unsigned seed = argc > 1 ? (unsigned)atoi(argv[1]) : 1;
    srand(seed);
    learned_init(&L, 2.0);
    block_enabled = 0;

    run_until(1062.5);
    printf("seed %u: trained=%d drivetrain samples %d, physics samples %d\n",
           seed, L.trained, L.drive.ns, L.phys.ns);
    learned_describe(&L, stdout);
    report("training period", 1000);

    /* long normal drive: any alarm here is a false alarm */
    run_until(4000.0);
    report("NORMAL 3000 s (false alarms)", 1062.5);

    /* record some braking BRAKES frames for the replay test */
    while (nrec < 500) {
        run_until(1000.0 + now_tick * 0.01 + 0.01);
        if (v_veh.brake_pct > 10 && nrec < 500) {
            /* grab the last BRAKES frame by rebuilding it */
            vcan_frame_t f; mkframe(&f, ID_BRAKES);
            f.data[0] = (uint8_t)v_veh.brake_pct; f.data[1] = 1;
            car_seal(&f, &c_brk); rec[nrec++] = f;
        }
    }
    n_drive = n_phys = 0;

    /* find a cruise moment: plan time mod 60 == 20 s */
    #define AT_PHASE(ph) run_until(1000.0 + now_tick * 0.01 + (ph) - fmod(1000.0 + now_tick * 0.01, 60.0) + 60.0)

    AT_PHASE(20); { double t0 = T; rogue = 1; run_until(t0 + 10); rogue = 0; report("ROGUE ECU at cruise (detect only)", t0); }
    run_until(T + 60); n_drive = n_phys = 0;
    AT_PHASE(52); { double t0 = T; rogue = 1; run_until(t0 + 10); rogue = 0; report("ROGUE ECU at a stop (detect only)", t0);
                    printf("    -> true speed after: %.1f km/h (plan %.1f)\n", speed, drive_target_kmh(T)); }
    run_until(T + 60); n_drive = n_phys = 0;
    block_enabled = 1;
    AT_PHASE(52); { double t0 = T; rogue = 1; run_until(t0 + 10);
                    printf("    with blocking: engine blocked=%d, true speed %.1f km/h (plan %.1f)\n",
                           engine_blocked, speed, drive_target_kmh(T));
                    rogue = 0; report("ROGUE ECU at a stop (BLOCK)", t0);
                    double t1 = T; run_until(t1 + 30); report("  ...30 s in limp mode after block", t1); }
    engine_blocked = 0; block_enabled = 0;
    run_until(T + 60); n_drive = n_phys = 0;

    AT_PHASE(20); { double t0 = T; spoof = 1; run_until(t0 + 10); spoof = 0; report("SPEED SPOOF at cruise", t0); }
    { double t0 = T; run_until(t0 + 30); report("  ...30 s after spoof (false?)", t0); }
    /* spoof again WITH blocking on: must never block the real engine ECU */
    run_until(T + 30); n_drive = n_phys = 0; block_enabled = 1;
    AT_PHASE(20); { double t0 = T; spoof = 1; run_until(t0 + 10); spoof = 0; run_until(t0 + 40);
                    printf("    spoof with blocking on: real engine ECU blocked by mistake? %s\n",
                           engine_blocked ? "YES (bad)" : "no (good)");
                    report("SPEED SPOOF + 30 s, BLOCK mode", t0); }
    engine_blocked = 0; block_enabled = 0;
    run_until(T + 30); n_drive = n_phys = 0;
    AT_PHASE(20); { double t0 = T; replay = 1; run_until(t0 + 5); replay = 0; report("BRAKE REPLAY at cruise", t0); }
    run_until(T + 60); n_drive = n_phys = 0;
    AT_PHASE(8); { double t0 = T; frozen_ecus = 1; run_until(t0 + 10); frozen_ecus = 0; report("CPU HOG (ECUs frozen 10 s)", t0); }
    { double t0 = T; run_until(t0 + 30); report("  ...30 s after hog", t0); }

    /* save / load round trip */
    learned_save(&L, "/tmp/model_test.txt");
    learned_t L2; learned_init(&L2, 2.0);
    printf("  save/load: %s\n", learned_load(&L2, "/tmp/model_test.txt") == 0 &&
           fabs(L2.phys.w[0] - L.phys.w[0]) < 1e-6 ? "ok" : "FAILED");
    return 0;
}
