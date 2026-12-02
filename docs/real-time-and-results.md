# Real-time priorities and test results

## CPU-hog attack and real-time priorities

**The attack** (`attacker hog 10`): sends **zero CAN messages**, so no network IDS can see it. It raises its own priority as high as a normal (non-root) user is allowed (63) and spins on every CPU. Real-world version: a hacked infotainment app. If the car's control software runs at ordinary priority (10, QNX's default), it stops getting CPU time.

**Measuring it** (`rt_sleep_until()` in `car.h`): every car process sleeps until an exact deadline, then checks how late it actually woke up. If it is later than a whole period (10 ms), it **missed a deadline**: a message the car needed was never sent on time. Every 2 s each process prints e.g. `timing ecu_engine prio 70 | late avg 4.1 us | max 31.0 us | missed 0 (total 0)`. `canary.sh timing` shows all four. After a miss, the ECU restarts its schedule from "now" instead of firing a burst of catch-up messages (real ECUs skip missed cycles too).

**The fix: QNX real-time priorities.** QNX priorities go 1 to 255, and a normal user can only reach 63. `canary.sh up --rt` starts the car at **priority 70** (the code reads `CANARY_PRIO` and calls `pthread_setschedparam`); `ids --rt` runs the IDS at 65. QNX's scheduler always runs the highest-priority thread that is ready, so nothing the attacker does without root can take CPU time from the car.

**Test results (Nov 23), 10-second hog:**

| Run | Car priority | Missed deadlines during attack |
|---|---|---|
| Before (`up`) | 10 (normal) | **~1,000**, i.e. every single 10 ms deadline for 10 s. The car was uncontrolled. |
| After (`up --rt`) | 70 (real-time) | **~1** |

During both runs the terminals froze for about 10 s. That's expected: SSH, the shell and the `timing` display run at normal priority, so they get starved too. Only the car is protected, which is exactly what you want in a car: the radio can lag, the brakes can't.

**FAQ:**
- *Why does the IDS not catch this?* It watches the network, and the hog never touches the network. That's the point: security needs layers. Detection for network attacks, the OS scheduler for CPU attacks.
- *Why is there still 1 miss?* QNX runs inside QEMU on Windows. Windows can briefly pause the whole virtual machine, and nothing inside QNX can prevent that. On real automotive hardware there is no host OS underneath.
- *Couldn't the attacker just pick priority 70 too?* Not without root. Priorities above 63 are reserved for privileged processes, and the attacker runs as qnxuser (same reason it can't unblock itself in Part 5).
- *What about the bus (vcan)? You didn't raise its priority.* QNX **priority inheritance**: when a priority-70 ECU sends a message to vcan, the vcan thread handling it runs at 70 for that work. So the server automatically runs at the priority of whoever it's serving. That's one of the reasons QNX message passing suits real-time systems.
- *Why missed deadlines instead of just "slow"?* In a car, a late brake message is as bad as a missing one. Real-time means "on time, every time," not "fast on average."

## Defenses OFF vs ON, full run with the dashboard (Dec 1)

> Note: these runs were before **limp mode** was added (see `learned-ai-detector.md`). Now, when a CPU hog freezes the engine ECU for more than 100 ms, the engine falls back to idle instead of holding its last command, so the undefended car loses power and falls behind the plan.

Defenses OFF = `up` (car at priority 10) + `ids --no-block`. Defenses ON = `up --rt` (car at 70) + `ids --rt` (IDS at 65).

| Attack | Defenses OFF | Defenses ON |
|---|---|---|
| Spoof speed (200 km/h, 10 s) | IDS detects everything (IMPOSTOR ~960, PHYSICS ~1,000) but can't act. Driver believes 200, brakes; true speed falls from 100 to 0 while the plan is still 100. | IMPOSTOR, COUNTER, PHYSICS each see 1 frame, attacker QUARANTINED; 999 of 1,000 fake frames dropped. Network, true speed and plan all stay at 100. |
| CPU hog (8 threads at prio 63, 10 s) | Every ECU deadline missed (~1,000 each, ~2,000+ per process over two runs). Car stuck on its last command: started at a stop with brakes held, so it sat still while the driver wanted to go, coming back 58 km/h vs plan 99. IDS starved too (saw only ~50 msg/s). | 0 / 0 / 1 missed (the 1 = emulator hiccup). True speed stays on the plan the whole time. |

**Why the physics process matters:** `vehicle` (the real world + wheel sensor) runs at priority 90 always. Checked from its timestamped log: no gap during the hog, so physics kept running while the ECUs were frozen, exactly like a real car whose computers lock up: it keeps moving on the last command.

