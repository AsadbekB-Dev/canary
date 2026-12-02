/*
 * vcan.h - shared definitions for the CANary virtual CAN bus.
 *
 * Every program that talks on the bus (car parts, attacker, IDS, bridge)
 * includes this file so they all agree on what one CAN message looks like.
 */
#ifndef VCAN_H
#define VCAN_H

#include <stdint.h>
#include <devctl.h>

/* Where the bus lives in the QNX path space. */
#define VCAN_PATH "/dev/vcan0"

/*
 * One CAN frame (32 bytes).
 *
 * The first part mirrors a real classic CAN frame: an 11-bit ID and up to
 * 8 data bytes. The last three fields are filled in by the bus itself, not
 * by the sender, so nobody can fake them:
 *   ts_ns   - when the bus received the frame (monotonic clock, nanoseconds)
 *   src_pid - which QNX process sent it
 *   seq     - global sequence number, so readers can spot gaps
 */
typedef struct {
    uint32_t id;        /* 11-bit standard CAN ID (0x000-0x7FF) */
    uint8_t  dlc;       /* data length code: 0-8 bytes */
    uint8_t  pad[3];
    uint8_t  data[8];
    uint64_t ts_ns;     /* set by the bus */
    int32_t  src_pid;   /* set by the bus */
    uint32_t seq;       /* set by the bus */
} vcan_frame_t;

/*
 * Quarantine commands (devctl), sent to the bus by the IDS.
 * Only root may use them, so an attacker running as a normal user
 * cannot unblock itself or block the real car parts.
 *
 *   DCMD_VCAN_BLOCK    pid in        -> bus silently drops every frame that pid sends
 *   DCMD_VCAN_UNBLOCK  pid in        -> take a pid off the list
 *   DCMD_VCAN_CLEAR    nothing       -> empty the list (the IDS does this when it starts)
 *   DCMD_VCAN_QUERY    pid in/out    -> how many frames from that pid were dropped
 */
typedef struct {
    int32_t  pid;
    uint32_t pad;
    uint64_t dropped;   /* filled in by the bus for DCMD_VCAN_QUERY */
} vcan_block_t;

#define DCMD_VCAN_BLOCK    __DIOT (_DCMD_MISC, 0x51, vcan_block_t)
#define DCMD_VCAN_UNBLOCK  __DIOT (_DCMD_MISC, 0x52, vcan_block_t)
#define DCMD_VCAN_CLEAR    __DION (_DCMD_MISC, 0x53)
#define DCMD_VCAN_QUERY    __DIOTF(_DCMD_MISC, 0x54, vcan_block_t)

#endif /* VCAN_H */
