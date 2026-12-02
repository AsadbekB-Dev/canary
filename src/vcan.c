/*
 * vcan.c - the CANary virtual CAN bus, a QNX resource manager.
 *
 * It creates /dev/vcan0. Any program can open it and:
 *   - write() whole vcan_frame_t structs to send CAN frames
 *   - read() to receive every frame sent by OTHER programs (like real CAN,
 *     a sender does not hear its own frames)
 *
 * How it works (QNX concepts):
 *   - A resource manager is a normal process that registers a path name.
 *     When a program calls open/read/write on that path, the QNX kernel turns
 *     those calls into messages sent to us (message passing).
 *   - Each open() gets its own "OCB" (open control block). We give every OCB
 *     its own queue, so every reader gets its own copy of each frame.
 *   - If a reader asks for data and its queue is empty, we don't answer yet.
 *     The reader stays blocked until a frame arrives, then we reply. That is
 *     how blocking reads work in QNX: the server simply delays its reply.
 *
 *   - Quarantine: the IDS can tell the bus (with devctl, root only) to block a
 *     process. The bus then silently drops everything that process sends,
 *     like a security gateway cutting off a compromised ECU. The sender's
 *     write() still "succeeds", so the attacker doesn't even know.
 *
 * Runs single-threaded, so no locks are needed.
 * Must run as root (registering a path needs the PATHSPACE ability).
 */

struct vcan_ocb;
#define IOFUNC_OCB_T struct vcan_ocb   /* use our own OCB type (must come first) */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/neutrino.h>

#include "vcan.h"

#define QLEN      256   /* frames buffered per reader before the oldest are dropped */
#define MAX_BATCH 64    /* most frames handed back by one read() */

/* Our OCB: the standard QNX header first, then our per-reader state. */
struct vcan_ocb {
    iofunc_ocb_t     hdr;           /* must be first */
    struct vcan_ocb *next;          /* list of every open connection */
    vcan_frame_t     q[QLEN];       /* ring buffer of frames waiting for this reader */
    unsigned         head;          /* index of the oldest queued frame */
    unsigned         count;         /* number of queued frames */
    uint64_t         dropped;       /* frames lost because this reader fell behind */
    int              blocked_rcvid; /* reader waiting in read(), or -1 */
    unsigned         blocked_max;   /* how many frames that waiting read() can take */
};

#define MAX_BLOCKED 32

typedef struct {
    int32_t  pid;
    uint64_t dropped;
} blocked_t;

static blocked_t               g_blocked[MAX_BLOCKED];   /* pid 0 = free slot */

static struct vcan_ocb        *g_conns;   /* every open connection */
static uint32_t                g_seq;     /* global frame counter */
static iofunc_attr_t           g_attr;
static resmgr_connect_funcs_t  g_connect_funcs;
static resmgr_io_funcs_t       g_io_funcs;

static uint64_t now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* ---------- quarantine list ---------- */

static blocked_t *find_blocked(int32_t pid)
{
    for (int i = 0; i < MAX_BLOCKED; i++) {
        if (g_blocked[i].pid == pid && pid != 0) {
            return &g_blocked[i];
        }
    }
    return NULL;
}

/* ---------- per-reader queue ---------- */

static void q_push(struct vcan_ocb *o, const vcan_frame_t *f)
{
    if (o->count == QLEN) {            /* full: drop the oldest, keep the newest */
        o->head = (o->head + 1) % QLEN;
        o->count--;
        o->dropped++;
    }
    o->q[(o->head + o->count) % QLEN] = *f;
    o->count++;
}

static unsigned q_drain(struct vcan_ocb *o, vcan_frame_t *out, unsigned max)
{
    unsigned n = 0;
    while (n < max && o->count > 0) {
        out[n++] = o->q[o->head];
        o->head = (o->head + 1) % QLEN;
        o->count--;
    }
    return n;
}

/* Hand queued frames to a reader that is blocked waiting in read(). */
static void wake_reader(struct vcan_ocb *o)
{
    vcan_frame_t buf[MAX_BATCH];
    unsigned n = q_drain(o, buf, o->blocked_max);
    MsgReply(o->blocked_rcvid, (long)(n * sizeof buf[0]), buf, n * sizeof buf[0]);
    o->blocked_rcvid = -1;
}

/* Broadcast one frame to every reader except the sender. */
static void deliver(const vcan_frame_t *f, const struct vcan_ocb *sender)
{
    for (struct vcan_ocb *o = g_conns; o != NULL; o = o->next) {
        if (o == sender || !(o->hdr.ioflag & _IO_FLAG_RD)) {
            continue;
        }
        q_push(o, f);
        if (o->blocked_rcvid != -1) {
            wake_reader(o);
        }
    }
}

/* ---------- OCB lifecycle (one per open) ---------- */

static struct vcan_ocb *vcan_ocb_calloc(resmgr_context_t *ctp, iofunc_attr_t *attr)
{
    (void)ctp;
    (void)attr;
    struct vcan_ocb *o = calloc(1, sizeof *o);
    if (o == NULL) {
        return NULL;
    }
    o->blocked_rcvid = -1;
    o->next = g_conns;
    g_conns = o;
    return o;
}

static void vcan_ocb_free(struct vcan_ocb *o)
{
    struct vcan_ocb **pp = &g_conns;
    while (*pp != NULL && *pp != o) {
        pp = &(*pp)->next;
    }
    if (*pp != NULL) {
        *pp = o->next;
    }
    if (o->blocked_rcvid != -1) {
        MsgError(o->blocked_rcvid, EBADF);
    }
    free(o);
}

/* ---------- message handlers ---------- */

static int vcan_read(resmgr_context_t *ctp, io_read_t *msg, struct vcan_ocb *o)
{
    int nonblock = 0;
    int status = iofunc_read_verify(ctp, msg, (void *)o, &nonblock);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }
    /* Honor O_NONBLOCK directly from the open flags as well, so a reader that
     * asked "don't make me wait" never gets parked. */
    if ((o->hdr.ioflag & O_NONBLOCK) || (msg->i.xtype & _IO_XFLAG_NONBLOCK)) {
        nonblock = 1;
    }

    unsigned max = (unsigned)(msg->i.nbytes / sizeof(vcan_frame_t));
    if (max == 0) {
        return EINVAL;                 /* buffer too small for even one frame */
    }
    if (max > MAX_BATCH) {
        max = MAX_BATCH;
    }

    if (o->count == 0) {
        if (nonblock) {
            return EAGAIN;
        }
        if (o->blocked_rcvid != -1) {
            return EBUSY;              /* one waiting read per open is enough */
        }
        o->blocked_rcvid = ctp->rcvid; /* don't reply now: the reader waits */
        o->blocked_max = max;
        return _RESMGR_NOREPLY;
    }

    vcan_frame_t buf[MAX_BATCH];
    unsigned n = q_drain(o, buf, max);
    MsgReply(ctp->rcvid, (long)(n * sizeof buf[0]), buf, n * sizeof buf[0]);
    return _RESMGR_NOREPLY;
}

static int vcan_write(resmgr_context_t *ctp, io_write_t *msg, struct vcan_ocb *o)
{
    int status = iofunc_write_verify(ctp, msg, (void *)o, NULL);
    if (status != EOK) {
        return status;
    }
    if ((msg->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE) {
        return ENOSYS;
    }

    size_t nbytes = _IO_WRITE_GET_NBYTES(msg);
    if (nbytes == 0 || nbytes % sizeof(vcan_frame_t) != 0) {
        return EINVAL;                 /* only whole frames allowed */
    }

    size_t nframes = nbytes / sizeof(vcan_frame_t);

    /* Quarantined sender: accept the write, deliver nothing. */
    blocked_t *b = find_blocked(ctp->info.pid);
    if (b != NULL) {
        b->dropped += nframes;
        _IO_SET_WRITE_NBYTES(ctp, nbytes);
        return EOK;
    }

    for (size_t i = 0; i < nframes; i++) {
        vcan_frame_t f;
        size_t off = sizeof(msg->i) + i * sizeof f;
        if (resmgr_msgread(ctp, &f, sizeof f, off) != (ssize_t)sizeof f) {
            return EIO;
        }
        if (f.dlc > 8 || f.id > 0x7FF) {
            return EINVAL;             /* not a valid classic CAN frame */
        }
        /* The bus stamps these itself; whatever the sender put here is ignored. */
        f.ts_ns   = now_ns();
        f.src_pid = ctp->info.pid;
        f.seq     = ++g_seq;
        deliver(&f, o);
    }

    _IO_SET_WRITE_NBYTES(ctp, nbytes);
    return EOK;
}

/* devctl: the quarantine commands (root only). */
static int vcan_devctl(resmgr_context_t *ctp, io_devctl_t *msg, struct vcan_ocb *o)
{
    int status = iofunc_devctl_default(ctp, msg, (void *)o);
    if (status != _RESMGR_DEFAULT) {
        return status;
    }

    unsigned dcmd = (unsigned)msg->i.dcmd;
    if (dcmd != DCMD_VCAN_BLOCK && dcmd != DCMD_VCAN_UNBLOCK &&
        dcmd != DCMD_VCAN_CLEAR && dcmd != DCMD_VCAN_QUERY) {
        return ENOTTY;                 /* not one of ours */
    }

    /* Only root may change or read the quarantine list. */
    struct _client_info *ci = NULL;
    if (ConnectClientInfoExt(ctp->info.scoid, &ci, 0) == -1) {
        return errno;
    }
    int is_root = (ci->cred.euid == 0);
    ClientInfoExtFree(&ci);
    if (!is_root) {
        return EPERM;
    }

    vcan_block_t *req = _DEVCTL_DATA(msg->i);
    if (dcmd != DCMD_VCAN_CLEAR && msg->i.nbytes < sizeof *req) {
        return EINVAL;
    }

    int nbytes_out = 0;
    switch (dcmd) {
    case DCMD_VCAN_BLOCK:
        if (req->pid <= 0) {
            return EINVAL;
        }
        if (find_blocked(req->pid) == NULL) {
            blocked_t *slot = NULL;
            for (int i = 0; slot == NULL && i < MAX_BLOCKED; i++) {
                if (g_blocked[i].pid == 0) {
                    slot = &g_blocked[i];
                }
            }
            if (slot == NULL) {
                return ENOSPC;
            }
            slot->pid = req->pid;
            slot->dropped = 0;
            printf("vcan: QUARANTINE pid %d\n", req->pid);
            fflush(stdout);
        }
        break;
    case DCMD_VCAN_UNBLOCK: {
        blocked_t *bl = find_blocked(req->pid);
        if (bl != NULL) {
            bl->pid = 0;
        }
        break;
    }
    case DCMD_VCAN_CLEAR:
        memset(g_blocked, 0, sizeof g_blocked);
        printf("vcan: quarantine list cleared\n");
        fflush(stdout);
        break;
    case DCMD_VCAN_QUERY: {
        blocked_t *bl = find_blocked(req->pid);
        req->dropped = bl ? bl->dropped : 0;
        nbytes_out = sizeof *req;
        break;
    }
    }

    memset(&msg->o, 0, sizeof msg->o);
    msg->o.ret_val = 0;
    msg->o.nbytes = (uint32_t)nbytes_out;
    return _RESMGR_PTR(ctp, &msg->o, sizeof msg->o + (size_t)nbytes_out);
}

/* A blocked reader was interrupted (signal or killed): release it. */
static int vcan_unblock(resmgr_context_t *ctp, io_pulse_t *msg, struct vcan_ocb *o)
{
    (void)ctp;
    (void)msg;
    if (o->blocked_rcvid != -1) {
        MsgError(o->blocked_rcvid, EINTR);
        o->blocked_rcvid = -1;
    }
    return _RESMGR_NOREPLY;
}

/* ---------- startup ---------- */

int main(void)
{
    dispatch_t *dpp = dispatch_create();
    if (dpp == NULL) {
        perror("vcan: dispatch_create");
        return 1;
    }

    resmgr_attr_t rattr;
    memset(&rattr, 0, sizeof rattr);
    rattr.nparts_max   = 1;
    rattr.msg_max_size = 4096;

    iofunc_func_init(_RESMGR_CONNECT_NFUNCS, &g_connect_funcs,
                     _RESMGR_IO_NFUNCS, &g_io_funcs);
    g_io_funcs.read    = vcan_read;
    g_io_funcs.write   = vcan_write;
    g_io_funcs.unblock = vcan_unblock;
    g_io_funcs.devctl  = vcan_devctl;

    static iofunc_funcs_t ocb_funcs = {
        .nfuncs     = _IOFUNC_NFUNCS,
        .ocb_calloc = vcan_ocb_calloc,
        .ocb_free   = vcan_ocb_free,
    };
    static iofunc_mount_t mount = { .funcs = &ocb_funcs };

    iofunc_attr_init(&g_attr, S_IFCHR | 0666, NULL, NULL);
    g_attr.mount = &mount;

    if (resmgr_attach(dpp, &rattr, VCAN_PATH, _FTYPE_ANY, 0,
                      &g_connect_funcs, &g_io_funcs, &g_attr) == -1) {
        perror("vcan: resmgr_attach (are you root?)");
        return 1;
    }

    dispatch_context_t *ctp = dispatch_context_alloc(dpp);
    if (ctp == NULL) {
        perror("vcan: dispatch_context_alloc");
        return 1;
    }

    printf("vcan: bus up at %s (frame = %zu bytes)\n", VCAN_PATH, sizeof(vcan_frame_t));
    fflush(stdout);

    for (;;) {
        ctp = dispatch_block(ctp);     /* wait for the next message */
        if (ctp == NULL) {
            perror("vcan: dispatch_block");
            return 1;
        }
        dispatch_handler(ctp);         /* calls vcan_read / vcan_write / ... */
    }
}
