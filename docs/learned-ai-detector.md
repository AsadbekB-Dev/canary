# LEARNED: the on-device AI detector

## The problem it solves
All 7 rule-based detectors miss one attack: a **hacked ECU**. If the engine ECU's own software is compromised (a malicious firmware update, an exploit), its messages:
- come from the real sender → IMPOSTOR passes
- arrive on schedule → RATE passes
- have correct counters and checksums → COUNTER, CHECKSUM pass
- carry values that are physically possible → PHYSICS passes

What gives it away is that **the signals stop fitting together**: the throttle no longer follows the driver's pedal.

## The new attack: `attack rogue-ecu 10`
Simulates the real engine ECU being hacked for 10 s: it ignores the pedal and opens the throttle to 100% (unintended acceleration). It still changes the throttle only 2% per 10 ms, keeps its identity, schedule, counters and checksums. (How it's simulated: the attacker leaves a note in `/tmp/canary_rogue`; the engine ECU checks it every 100 ms. See `rogue_active()` in `src/ecu_engine.c`.)

## How LEARNED works (`include/learned.h`)
1. **Training (first 60 s = one full drive cycle):** it records samples of normal driving and fits two **linear regression** models by least squares, right on QNX. No cloud, no pre-trained weights.
   - **DRIVETRAIN:** `throttle = w1 × pedal(now) + w2 × pedal(50 ms ago) + w3` ("how does the engine ECU respond to the pedal?"). Learned: about 0.84 / 0.16 / 0.01.
   - **PHYSICS:** `dv/dt = w1 × throttle + w2 × speed + w3 × brake + w4` ("how does speed respond to throttle and brakes?"). It **rediscovers the car's real physics**: learned +0.110, −0.0275, −0.250, the exact constants coded into `vehicle.c`.
2. **Thresholds from data:** it replays the training data to see how big its prediction error ever gets in normal driving, and sets the alarm at 6× that (or a floor: 8% throttle, 4 km/h/s).
3. **Detection:** every frame, predict what the signal should be, compare with reality. The error is smoothed (exponential moving average, about 200 ms) so one noisy frame can't trigger it; over the threshold for 3 frames in a row = anomaly.
4. **Response:** a DRIVETRAIN anomaly where the engine delivers **more power than expected** for the pedal (the dangerous direction) gets the engine ECU **quarantined**. Anything else only alerts, because a normal lag (throttle catching up after a sudden pedal change) can also look unusual.
5. **Saved model:** written to `/tmp/canary/model.txt`; restarting the IDS loads it instantly. `ids --retrain` learns from scratch.

## Limp mode (`src/vehicle.c`)
If no ENGINE message arrives for 100 ms (ECU frozen, crashed, or quarantined), the engine falls back to idle: no power, brakes still work. Real cars have the same kind of fail-safe. So cutting off a hacked engine ECU leaves the car **safe but unable to drive** until the ECU is fixed (restart the IDS to clear the quarantine).

## Test results
**Simulation on a PC** (`test/learned_sim.c`, same formulas as the car, 6 random seeds):
- 0 false alarms in 3,000 s (50 min) of normal driving, every seed
- hacked ECU detected **160 ms** after it starts
- with blocking: engine quarantined, car stops safely, no further alarms in limp mode
- 10 s speed spoof with blocking on: the real engine ECU was **never** blocked by mistake

**On QNX (Dec 1):**

| Hacked engine ECU | Result |
|---|---|
| Defenses ON (car stopped at a "light") | `ALERT LEARNED id 0x0C0` and `BLOCK ... QUARANTINED` in the **same millisecond** (82.844 s). Totals: `LEARNED 1`, every other detector 0. 1,124 frames dropped, ENGINE traffic 0, LIMP MODE on, car stayed stopped. |
| Defenses OFF (during the climb to 100) | Car went to **109 km/h vs plan 100** with the driver braking against it. LEARNED 1,774 alerts, every other detector 0, BLOCKED 0. |


## FAQ
- *Is linear regression really AI?* It's machine learning: the model's behaviour comes from data, not from rules someone wrote. We chose a small, explainable model on purpose: in a safety-critical car you need to know why it raised an alarm, it has to run in real time on an embedded CPU, and it must never surprise you with false positives. A deep network would be harder to trust and certify.
- *What if the attack happens during training?* Then the model learns it as normal. In a real car you'd train on known-good data at the factory (or validate the model before trusting it), which is why the model is saved and reloaded instead of retrained every start.
- *Why does it only block over-delivery?* A sudden pedal change makes the throttle lag behind for a moment, which also looks unusual. Under-delivery is never dangerous on its own, so it only alerts. Over-delivery (more power than the driver asked for) is the dangerous case, so that's the one that blocks.
- *Why not block the ECU forever?* We do, until the IDS restarts, the same way a real car would stay in limp mode until a mechanic fixes it. Letting a known-compromised ECU back on the bus automatically would be worse.
- *How fast?* 160 ms in simulation from the moment the ECU goes rogue; on QNX the block came in the same millisecond as the alert. The throttle can only climb 2% per 10 ms, so it is caught within a few percent of extra throttle.
