# CANary

**Real-time CAN-bus intrusion detection and response for cars, built on QNX 8.0.**

CANary watches every message on a car's CAN network, catches attacks with seven rule-based detectors plus an on-device machine-learning model, and cuts the attacker off at the bus within a millisecond, while QNX's real-time scheduler keeps the car's own computers on schedule even when malware tries to starve them.

> 🎥 **Demo video (under 3 min):** https://youtu.be/NzqG52zal8s  
> Category: **Automotive & Mobility** · Target: **QNX 8.0 on QEMU (x86_64)** · Language: **C** (dashboard: Python + HTML)

---

## Why

A car's ECUs (engine, brakes, ...) talk over **CAN**, a network designed in the 1980s for reliability, not security. Any device on the bus can send any message, and nobody can tell who sent it. Researchers have used this to remotely control a Jeep's brakes and steering (2015, 1.4 million vehicles recalled), and thieves steal cars today by splicing into CAN wiring behind a headlight ("CAN injection", CVE-2023-29389).

Modern cars add gateways and message authentication, but not on every message or every car, and regulations like **UN R155** require carmakers to monitor for attacks. CANary is that monitoring layer, plus a response, running on the OS that already runs in over 275 million cars.

## What it does

| Attack | Without CANary | With CANary |
|---|---|---|
| **Speed spoof** (fake 200 km/h, valid checksum) | Driver believes it, brakes hard, car stops on the highway | IMPOSTOR catches it, attacker **quarantined 0.07-0.31 ms** after detection; 999 of 1,000 fake frames never reach the car |
| **Brake spoof / replay** | Network says brakes released / braking when they aren't | Caught by IMPOSTOR, COUNTER, RATE, CONSIST; attacker quarantined |
| **Flood** (DoS, ID 0x000 at ~600,000 frames/s) | Real messages lost | UNKNOWN catches 98%+, flooder quarantined (32 frames got through, 7M dropped) |
| **CPU hog** (malware at max user priority, no CAN frames at all) | Every ECU deadline missed (~1,000 in 10 s); car stops being controlled | QNX real-time priorities: **0 missed deadlines**, car stays on plan |
| **Hacked engine ECU** (real sender, perfect timing, valid checksums, floors the throttle) | All 7 rules pass it; car accelerates against the brakes | **LEARNED (AI)** catches it alone; engine ECU quarantined **in the same millisecond**, car falls back to limp mode |

Zero false alarms in normal driving (on QNX, and 3,000 s of simulated driving per test seed for the ML model).

## Architecture

```mermaid
flowchart LR
    subgraph QNX["QNX 8.0 (QEMU)"]
        direction LR
        D[driver<br/>prio 70] -- PEDALS --> BUS
        E[ecu_engine<br/>prio 70] -- ENGINE --> BUS
        B[ecu_brakes<br/>prio 70] -- BRAKES --> BUS
        V[vehicle physics<br/>prio 90] -- SPEED --> BUS
        BUS(("/dev/vcan0<br/>vcan resource manager"))
        BUS -- every frame --> IDS[canary_ids<br/>7 rules + LEARNED<br/>prio 65]
        IDS -- "devctl BLOCK pid<br/>(root only)" --> BUS
        A[attacker<br/>qnxuser, prio ≤ 63] -. spoof / flood / replay .-> BUS
        A -. CPU hog .-> CPU[(CPUs)]
        BUS -- read-only --> T[canary_tel]
    end
    T -- JSON over SSH --> S[dash/server.py] -- SSE --> W[Browser dashboard]
```

Every box inside QNX is a **separate process**. They only talk through the bus, using plain `open()` / `read()` / `write()`, exactly as they would with a real CAN driver.

## How it uses QNX (evidence)

| QNX feature | Where | What it does |
|---|---|---|
| **Resource manager** | `src/vcan.c`: `main()` → `resmgr_attach(... "/dev/vcan0" ...)`, `dispatch_block()` / `dispatch_handler()` | The virtual CAN bus is a normal user-space process that owns `/dev/vcan0`. A bug in it can't crash the kernel. |
| **Message passing / blocking reads** | `src/vcan.c`: `vcan_read()` returns `_RESMGR_NOREPLY` when a queue is empty; `wake_reader()` calls `MsgReply()` when a frame arrives | Readers block simply because the server delays its reply: the QNX way. `O_NONBLOCK` readers (the ECUs) get `EAGAIN` instead. |
| **Per-open state (OCB)** | `src/vcan.c`: `vcan_ocb_calloc()`, `deliver()` | Each `open()` gets its own frame queue; a sender never hears its own frames, like real CAN. |
| **devctl control channel** | `include/vcan.h`: `DCMD_VCAN_BLOCK/UNBLOCK/CLEAR/QUERY`; `src/vcan.c`: `vcan_devctl()`; `src/canary_ids.c`: `respond()` | The IDS quarantines an attacker's pid at the bus. Its frames are silently dropped; its `write()` still "succeeds". |
| **Caller credentials** | `src/vcan.c`: `vcan_devctl()` → `ConnectClientInfoExt()` | Only root may quarantine. The attacker (qnxuser) can't unblock itself or block the real ECUs. |
| **Real-time priorities** | `include/car.h`: `rt_apply_priority()` → `pthread_setschedparam(SCHED_RR)`; `canary.sh up --rt` / `ids --rt` | Car at 70, IDS at 65: above the 63 a non-root process can reach, so a CPU-hogging attacker can't starve them. |
| **Priority inheritance** | `src/vcan.c` (no priority code needed) | The bus's receive thread runs at the priority of whichever ECU it is serving. |
| **Deadline scheduling + measurement** | `include/car.h`: `rt_sleep_until()` → `clock_nanosleep(TIMER_ABSTIME)` | Every ECU runs on exact 10 ms deadlines and measures how late it woke and how many deadlines it missed. |
| **Process tools** | `canary.sh`: `slay`, `pidin` | Start/stop/inspect the system on the target. |

Proof it runs on QNX: in the QNX shell, `pidin | grep -E 'vcan|ecu_|driver|vehicle|canary'` shows every process and its priority; `ls -l /dev/vcan0` shows the bus.

## The detectors

`src/canary_ids.c`, one pass over every frame:

| Detector | Catches | How |
|---|---|---|
| UNKNOWN | flood | ID not in the car's message dictionary (`include/car.h`) |
| CHECKSUM | sloppy injection | byte 7 checksum (AUTOSAR E2E-style) wrong |
| RATE | spoof, flood | an ID arrives much faster than its schedule |
| COUNTER | spoof, replay | rolling counter (byte 6) doesn't go up by exactly one |
| PHYSICS | speed spoof | speed changes faster than a car can accelerate |
| CONSIST | brake spoof, replay | brake pressure doesn't follow the brake pedal |
| IMPOSTOR | all injections | a known ID sent by a different process than the one that normally sends it (gateway-style; the bus stamps the sender) |
| **LEARNED (AI)** | **hacked ECU**, signal manipulation | see below |

Only detectors that identify the actual sender (IMPOSTOR, UNKNOWN, and LEARNED for engine over-delivery) can trigger a quarantine, so the real ECUs are never blocked by mistake.

### LEARNED: on-device machine learning (`include/learned.h`)

During the first 60 s of driving (one full drive cycle), LEARNED fits two **linear regression** models by least squares, on QNX, with no cloud and no pre-trained weights:

- **Drivetrain:** `throttle = w1·pedal(now) + w2·pedal(50 ms ago) + w3`
- **Physics:** `dv/dt = w1·throttle + w2·speed + w3·brake + w4`. It rediscovers the car's real physics constants on its own (learned +0.110, −0.0275, −0.250).

It sets alarm thresholds from how big its error ever got in normal driving, then checks every frame against its prediction (smoothed error over ~200 ms, 3 frames in a row over threshold). An engine delivering more power than the model expects for the driver's pedal gets quarantined; the car then drops into **limp mode** (`src/vehicle.c`: no ENGINE message for 100 ms → engine idles, brakes still work). The model is saved to `/tmp/canary/model.txt`.

A small, explainable model was chosen on purpose: it runs in real time on an embedded CPU, its alarms can be explained, and it was validated with zero false alarms (`test/learned_sim.c`).

## Repository layout

```
include/
  vcan.h          CAN frame format + devctl quarantine commands
  car.h           the car's "DBC" (message dictionary), E2E counter/checksum,
                  real-time helpers (rt_sleep_until, rt_apply_priority)
  learned.h       LEARNED machine-learning detector (pure C, also unit-tested on a PC)
src/
  vcan.c          virtual CAN bus: QNX resource manager for /dev/vcan0
  driver.c        follows a 60 s drive plan like cruise control (reads SPEED, sends PEDALS)
  ecu_engine.c    engine ECU (pedal -> throttle); can be "hacked" by the rogue-ecu attack
  ecu_brakes.c    brake ECU (brake pedal -> brake pressure)
  vehicle.c       the physical world: speed physics + wheel-speed sensor, limp mode
  canary_ids.c    the IDS: 7 rule-based detectors + LEARNED + quarantine
  attacker.c      flood, spoof speed/brakes, replay, CPU hog, rogue-ecu
  canary_tel.c    telemetry bridge for the dashboard (read-only)
  car_monitor.c   terminal dashboard;  vcan_send.c / vcan_dump.c: bus tools
dash/
  server.py       relays telemetry to the browser (Python standard library only)
  index.html      live dashboard
test/
  learned_sim.c   simulated car that tests LEARNED: false alarms + every attack
canary.sh         build, deploy and run everything from the host
```

## Build and run

**Requirements**
- **QNX SDP 8.0** (free non-commercial licence through the QNX Everywhere program), installed at `~/qnx800`
- **Toolchain:** `qcc -Vgcc_ntox86_64` (from the SDP)
- **Target:** QNX 8.0 **QEMU** x86_64 image made with `mkqnximage`, in `~/qnx800/images/qemu/qemu`, with SSH key login for `root` and `qnxuser`
- Host: Linux (tested on Ubuntu 24.04 under WSL2 on Windows 11) with `ssh`, `scp`, `python3`

**Target setup notes:** root SSH must allow key login. On the QNX 8.0 quick-start image, `/etc/ssh/sshd_config.d/98-qnx_qsti.conf` overrides the main config, so set `PermitRootLogin prohibit-password` there (keys only, never passwords).

**Run** (four terminals on the host):

```bash
# 1. start the QNX target (leave this terminal open)
source ~/qnx800/qnxsdp-env.sh && cd ~/qnx800/images/qemu/qemu && mkqnximage --run

# 2. build with qcc, copy to the target, start the car and the IDS
cd canary
bash canary.sh deploy          # builds every program and verifies the copy on QNX
bash canary.sh up --rt         # car at real-time priority 70   (plain "up" = defenses off)
bash canary.sh ids --rt        # IDS at priority 65, blocking on (--no-block = detect only,
                               # --retrain = learn the ML model again; first run trains 60 s)

# 3. live dashboard -> open http://localhost:8080
bash canary.sh dash

# 4. attacks (run as the unprivileged qnxuser)
bash canary.sh attack spoof speed 10
bash canary.sh attack spoof brakes 10
bash canary.sh attack replay 5 10
bash canary.sh attack flood 5
bash canary.sh attack hog 10
bash canary.sh attack rogue-ecu 10
```

Other commands: `canary.sh timing` (deadline stats), `truth` (true speed), `mon` (terminal dashboard), `buslog`, `status`, `sh` (root shell on QNX), `down`. `canary.sh` finds the target's IP with `mkqnximage --getip` (override with `CANARY_IP=...`).

**Test the ML detector on any PC** (no QNX needed; uses a stub `devctl.h`):

```bash
mkdir -p /tmp/stub && printf '#define __DIOT(a,b,c) 1\n#define __DIOF(a,b,c) 1\n#define __DIOTF(a,b,c) 1\n#define __DION(a,b) 1\n#define _DCMD_MISC 0\nint devctl(int,int,void*,unsigned long,int*);\n' > /tmp/stub/devctl.h
gcc -O2 -Iinclude -I/tmp/stub test/learned_sim.c -lm -o learned_sim && ./learned_sim 1
```

## Honest limitations

- **Simulated bus, real OS.** QEMU has no CAN hardware, so `/dev/vcan0` is a software bus. Everything above it uses the same `open/read/write` interface a real CAN driver would expose, so moving to hardware means replacing the bus layer. This is software-in-the-loop testing, the normal first step in automotive security work.
- **The bus knows the sender's pid.** Real CAN frames carry no sender. This models a secure gateway that knows which port a frame came from; most detectors don't use it.
- **IMPOSTOR and LEARNED learn at startup.** An attacker already active during learning would be learned as normal. A production system would load known-good configuration and models (CANary already saves and reloads the ML model).
- **1-2 missed deadlines now and then** on the defended car come from QEMU running on Windows (the host can pause the VM), not from QNX.

## More detail

- [`docs/real-time-and-results.md`](docs/real-time-and-results.md): the CPU-hog attack, real-time priorities, and the full defenses OFF vs ON results
- [`docs/learned-ai-detector.md`](docs/learned-ai-detector.md): how the LEARNED detector works, its test results, and design choices

## License

MIT, see [LICENSE](LICENSE).
