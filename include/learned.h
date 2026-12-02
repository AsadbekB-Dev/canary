/*
 * learned.h - LEARNED, CANary's on-device machine-learning detector.
 *
 * The 7 rule-based detectors each check one hand-written rule. They all miss
 * one kind of attack: a HACKED ECU. If the engine ECU's own software is
 * compromised and quietly sends wrong throttle values, the frames come from
 * the real sender (IMPOSTOR passes), on schedule (RATE passes), with good
 * counters and checksums, and the values are physically possible.
 *
 * What gives it away is that the signals stop fitting together. LEARNED
 * watches normal driving for one full drive cycle (60 s) and LEARNS two
 * models of how this particular car behaves, right on QNX (no cloud, no
 * pre-trained weights):
 *
 *   DRIVETRAIN  throttle = w1 x pedal(now) + w2 x pedal(50 ms ago) + w3
 *               "how does the engine ECU respond to the driver's pedal?"
 *
 *   PHYSICS     dv/dt = w1 x throttle + w2 x speed + w3 x brake + w4
 *               "how does the car's speed respond to throttle and brakes?"
 *               (the fitted weights rediscover the car's real physics:
 *                about +0.11, -0.0275, -0.25)
 *
 * Both are linear regression, fitted by least squares on the samples
 * collected during training. After training, every frame is checked against
 * the model's PREDICTION. The prediction error is smoothed (an exponential
 * moving average, so one noisy frame can't trigger it) and compared with
 * how big the error ever got during normal driving. If it stays above
 * max(6 x normal error, a floor) for 3 frames in a row: anomaly.
 *
 * Response: a DRIVETRAIN anomaly where the engine delivers MORE power than
 * the model expects for the driver's pedal (the dangerous direction) gets the
 * engine ECU quarantined; the car then limps (engine cut, brakes still work).
 * Anything else (less power than expected, PHYSICS anomalies) only alerts,
 * because a normal lag (throttle catching up to a pedal jump) can look odd too.
 *
 * The model is saved to /tmp/canary/model.txt, so restarting the IDS reuses
 * it ("canary_ids --retrain" learns again from scratch).
 *
 * Pure C with no QNX calls, so the same code is unit-tested on a PC with a
 * simulated car (test/learned_sim.c).
 */
#ifndef LEARNED_H
#define LEARNED_H

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "car.h"

#define LM_MAXF       4
#define LM_MAXS       12000          /* max training samples per model */
#define LM_TRAIN_S    60.0           /* one full drive cycle */
#define LM_K          6.0            /* threshold = K x normal smoothed error */
#define LM_RUN        3              /* frames in a row over threshold */

typedef struct {
    const char *name;
    int         nf;                  /* number of features (incl. constant) */
    double      alpha;               /* smoothing factor per frame */
    double      floor;               /* minimum threshold (units of target) */
    /* training samples */
    float       xs[LM_MAXS][LM_MAXF];
    float       ys[LM_MAXS];
    unsigned char resets[LM_MAXS];   /* 1 = gap before this sample */
    int         ns;
    /* learned */
    double      w[LM_MAXF];
    double      sigma;               /* std of raw error in training */
    double      fmax;                /* largest smoothed error in training */
    double      thr;                 /* alarm threshold */
    int         ready;
    /* live state */
    double      filt;
    int         over;
    double      last_pred, last_err;
} lm_t;

typedef struct {
    lm_t   drive, phys;
    double t_start;                  /* first frame time (s) */
    double train_from, train_until;  /* training window (s, bus clock) */
    int    trained;
    /* what we know about the car right now */
    double gas_hist[16];             /* gas pedal %, newest at [gas_pos] */
    int    gas_pos, gas_n;
    double throttle, brake, t_engine;
    int    have_throttle, have_brake;
    double v_prev, t_prev;
    int    have_v;
    int    pending_reset;
} learned_t;

/* ---- least squares (normal equations + tiny ridge, Gaussian elimination) ---- */

static inline double lm_predict(const lm_t *m, const double *x)
{
    double p = 0;
    for (int i = 0; i < m->nf; i++) {
        p += m->w[i] * x[i];
    }
    return p;
}

static inline int lm_fit(lm_t *m)
{
    int nf = m->nf;
    double A[LM_MAXF][LM_MAXF + 1];
    memset(A, 0, sizeof A);
    for (int s = 0; s < m->ns; s++) {
        for (int i = 0; i < nf; i++) {
            for (int j = 0; j < nf; j++) {
                A[i][j] += (double)m->xs[s][i] * m->xs[s][j];
            }
            A[i][nf] += (double)m->xs[s][i] * m->ys[s];
        }
    }
    double tr = 0;
    for (int i = 0; i < nf; i++) {
        tr += A[i][i];
    }
    for (int i = 0; i < nf; i++) {
        A[i][i] += 1e-9 * tr + 1e-9;      /* ridge: keeps it solvable */
    }
    for (int c = 0; c < nf; c++) {        /* elimination with partial pivoting */
        int piv = c;
        for (int r = c + 1; r < nf; r++) {
            if (fabs(A[r][c]) > fabs(A[piv][c])) {
                piv = r;
            }
        }
        if (fabs(A[piv][c]) < 1e-12) {
            return -1;
        }
        if (piv != c) {
            for (int k = 0; k <= nf; k++) {
                double t = A[c][k]; A[c][k] = A[piv][k]; A[piv][k] = t;
            }
        }
        for (int r = 0; r < nf; r++) {
            if (r != c) {
                double f = A[r][c] / A[c][c];
                for (int k = c; k <= nf; k++) {
                    A[r][k] -= f * A[c][k];
                }
            }
        }
    }
    for (int i = 0; i < nf; i++) {
        m->w[i] = A[i][nf] / A[i][i];
    }

    /* how big do the errors get in normal driving? replay the training data */
    double sse = 0, filt = 0, fmax = 0;
    for (int s = 0; s < m->ns; s++) {
        double x[LM_MAXF];
        for (int i = 0; i < nf; i++) {
            x[i] = m->xs[s][i];
        }
        double e = m->ys[s] - lm_predict(m, x);
        sse += e * e;
        if (m->resets[s]) {
            filt = 0;
        }
        filt += m->alpha * (e - filt);
        if (fabs(filt) > fmax) {
            fmax = fabs(filt);
        }
    }
    m->sigma = m->ns ? sqrt(sse / m->ns) : 0;
    m->fmax  = fmax;
    m->thr   = fmax * LM_K > m->floor ? fmax * LM_K : m->floor;
    m->ready = 1;
    m->filt  = 0;
    m->over  = 0;
    return 0;
}

static inline void lm_add(lm_t *m, const double *x, double y, int reset)
{
    if (m->ns >= LM_MAXS) {
        return;
    }
    for (int i = 0; i < m->nf; i++) {
        m->xs[m->ns][i] = (float)x[i];
    }
    m->ys[m->ns] = (float)y;
    m->resets[m->ns] = (unsigned char)reset;
    m->ns++;
}

/* Check one sample against a trained model. Returns 1 if anomalous. */
static inline int lm_check(lm_t *m, const double *x, double y, int reset)
{
    m->last_pred = lm_predict(m, x);
    m->last_err  = y - m->last_pred;
    if (reset) {
        m->filt = 0;
        m->over = 0;
    }
    m->filt += m->alpha * (m->last_err - m->filt);
    if (fabs(m->filt) > m->thr) {
        m->over++;
    } else {
        m->over = 0;
    }
    return m->over >= LM_RUN;
}

/* ---- setup ---- */

static inline void learned_init(learned_t *L, double learn_delay_s)
{
    memset(L, 0, sizeof *L);
    L->drive.name  = "drivetrain";
    L->drive.nf    = 3;          /* pedal now, pedal 50 ms ago, constant */
    L->drive.alpha = 0.05;       /* ~200 ms smoothing at 100 frames/s */
    L->drive.floor = 8.0;        /* % throttle */
    L->phys.name   = "physics";
    L->phys.nf     = 4;          /* throttle, speed, brake, constant */
    L->phys.alpha  = 0.10;       /* ~200 ms smoothing at 50 frames/s */
    L->phys.floor  = 4.0;        /* km/h per second */
    L->t_start     = -1;
    L->train_from  = learn_delay_s;   /* relative to first frame, fixed up later */
}

/* ---- per-frame processing ----
 * Returns 0 = nothing, 1 = DRIVETRAIN anomaly (on an ENGINE frame),
 *         2 = PHYSICS anomaly (on a SPEED frame). detail gets a description. */
static inline int learned_on_frame(learned_t *L, const vcan_frame_t *f, char *detail, size_t dn)
{
    double t = (double)f->ts_ns / 1e9;
    if (L->t_start < 0) {
        L->t_start     = t;
        L->train_until = t + L->train_from + LM_TRAIN_S;
        L->train_from  = t + L->train_from;
    }
    int training = !L->trained;
    if (training && t >= L->train_until) {
        lm_fit(&L->drive);
        lm_fit(&L->phys);
        L->trained = 1;
        training = 0;
    }
    int in_window = training && t >= L->train_from;
    int verdict = 0;

    switch (f->id) {
    case ID_PEDALS:
        L->gas_pos = (L->gas_pos + 1) & 15;
        L->gas_hist[L->gas_pos] = f->data[0];
        if (L->gas_n < 16) {
            L->gas_n++;
        }
        break;

    case ID_BRAKES:
        L->brake = f->data[0];
        L->have_brake = 1;
        break;

    case ID_ENGINE: {
        L->throttle = f->data[2];
        L->t_engine = t;
        L->have_throttle = 1;
        if (L->gas_n < 6) {
            break;
        }
        double x[3] = { L->gas_hist[L->gas_pos], L->gas_hist[(L->gas_pos - 5) & 15], 1.0 };
        double y = f->data[2];
        if (in_window) {
            lm_add(&L->drive, x, y, 0);
        } else if (L->trained && lm_check(&L->drive, x, y, 0)) {
            verdict = 1;
            snprintf(detail, dn, "throttle %.0f%% but learned model expects %.0f%% for pedal %.0f%%",
                     y, L->drive.last_pred, x[0]);
        }
        break;
    }

    case ID_SPEED: {
        double v = get_u16(&f->data[0]) / 100.0;
        if (L->have_v && L->have_throttle && L->have_brake) {
            double dt = t - L->t_prev;
            int moving = L->v_prev > 1.0 || v > 1.0;
            if (dt > 0.004 && dt < 0.06 && moving) {
                double dvdt = (v - L->v_prev) / dt;
                /* engine silent for 100 ms (ECU frozen or quarantined): the car is
                 * in limp mode, so the throttle actually applied is 0 */
                double thr = (t - L->t_engine > 0.1) ? 0.0 : L->throttle;
                double x[4] = { thr, L->v_prev, L->brake, 1.0 };
                if (in_window) {
                    lm_add(&L->phys, x, dvdt, L->pending_reset);
                } else if (L->trained && lm_check(&L->phys, x, dvdt, L->pending_reset)) {
                    verdict = 2;
                    snprintf(detail, dn, "speed changing %+.1f km/h/s, learned physics expects %+.1f",
                             dvdt, L->phys.last_pred);
                }
                L->pending_reset = 0;
            } else {
                L->pending_reset = 1;      /* stopped or a gap: restart smoothing */
            }
        }
        L->v_prev = v;
        L->t_prev = t;
        L->have_v = 1;
        break;
    }
    default:
        break;
    }
    return verdict;
}

/* Should this DRIVETRAIN anomaly trigger a block? (engine over-delivering) */
static inline int learned_should_block(const learned_t *L)
{
    return L->drive.filt > 0;
}

/* Training progress in seconds (0 before the window starts). */
static inline double learned_progress(const learned_t *L, double t_bus)
{
    if (L->trained) {
        return LM_TRAIN_S;
    }
    if (L->t_start < 0 || t_bus < L->train_from) {
        return 0;
    }
    return t_bus - L->train_from;
}

static inline void learned_describe(const learned_t *L, FILE *out)
{
    const lm_t *d = &L->drive, *p = &L->phys;
    fprintf(out, "LEARNED drivetrain: throttle = %.2f x pedal + %.2f x pedal(-50ms) %+.2f"
                 " | normal error %.2f%%, alarm at %.1f%%\n",
            d->w[0], d->w[1], d->w[2], d->sigma, d->thr);
    fprintf(out, "LEARNED physics: dv/dt = %+.4f x throttle %+.4f x speed %+.4f x brake %+.2f"
                 " | normal error %.2f km/h/s, alarm at %.1f\n",
            p->w[0], p->w[1], p->w[2], p->w[3], p->sigma, p->thr);
}

/* ---- save / load the trained model ---- */

static inline int learned_save(const learned_t *L, const char *path)
{
    FILE *fp = fopen(path, "w");
    if (fp == NULL) {
        return -1;
    }
    const lm_t *ms[2] = { &L->drive, &L->phys };
    for (int k = 0; k < 2; k++) {
        fprintf(fp, "%s %d", ms[k]->name, ms[k]->nf);
        for (int i = 0; i < ms[k]->nf; i++) {
            fprintf(fp, " %.9g", ms[k]->w[i]);
        }
        fprintf(fp, " %.9g %.9g %.9g\n", ms[k]->sigma, ms[k]->fmax, ms[k]->thr);
    }
    fclose(fp);
    return 0;
}

static inline int learned_load(learned_t *L, const char *path)
{
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }
    lm_t *ms[2] = { &L->drive, &L->phys };
    int ok = 1;
    for (int k = 0; k < 2 && ok; k++) {
        char name[32];
        int nf;
        if (fscanf(fp, "%31s %d", name, &nf) != 2 || nf != ms[k]->nf) {
            ok = 0;
            break;
        }
        for (int i = 0; i < nf; i++) {
            if (fscanf(fp, "%lf", &ms[k]->w[i]) != 1) {
                ok = 0;
            }
        }
        if (fscanf(fp, "%lf %lf %lf", &ms[k]->sigma, &ms[k]->fmax, &ms[k]->thr) != 3) {
            ok = 0;
        }
        ms[k]->ready = 1;
    }
    fclose(fp);
    if (ok) {
        L->trained = 1;
    }
    return ok ? 0 : -1;
}

#endif /* LEARNED_H */
