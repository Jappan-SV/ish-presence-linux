#!/usr/bin/env python3
"""
Intel ISH Presence Detection Daemon for Linux
Reverse-engineered for Lenovo IdeaPad Slim 5 Gen 9 (14IMH9)
See README.md for full documentation and installation instructions.
"""

import subprocess, sys, time, os, fcntl
from collections import deque

# ── Configuration ──────────────────────────────────────────────────────────────
HIDRAW_DEVICE     = '/dev/hidraw3'  # change if your sensor hub is on a different node
PATTERN           = bytes([0x02, 0x02, 0x06])
AWAY_SENTINEL     = 1500   # mm value the sensor reports when nobody is present
AWAY_TIMEOUT      = 20     # seconds of low movement variance before locking
VARIANCE_THRESHOLD = 8     # mm stddev required to count as "person present"
WINDOW            = 40     # rolling window size for stddev (~8 seconds at 5Hz)
AWAY_COUNT_LIMIT  = 5      # consecutive sentinel readings to confirm absence
USERNAME          = os.getenv('SUDO_USER', os.getenv('USER', 'user'))
# ───────────────────────────────────────────────────────────────────────────────


def lock():
    subprocess.run(["loginctl", "lock-session"], capture_output=True)
    print("🔒 Locked", flush=True)


def unlock():
    env = os.environ.copy()
    env["DISPLAY"] = ":0"
    env["XAUTHORITY"] = f"/home/{USERNAME}/.Xauthority"
    subprocess.run(["xset", "dpms", "force", "on"], env=env, capture_output=True)
    subprocess.run(["loginctl", "unlock-session"], capture_output=True)
    print("🔓 Unlocked", flush=True)


def stddev(vals):
    n = len(vals)
    if n < 2:
        return 0
    mean = sum(vals) / n
    return (sum((x - mean) ** 2 for x in vals) / n) ** 0.5


def main():
    is_locked       = False
    dist_history    = deque(maxlen=WINDOW)
    last_active     = None
    consecutive_away = 0
    confirmed_away  = False

    print(f"Presence daemon started (device: {HIDRAW_DEVICE})", flush=True)

    with open(HIDRAW_DEVICE, 'rb') as f:
        fd   = f.fileno()
        flag = fcntl.fcntl(fd, fcntl.F_GETFL)
        fcntl.fcntl(fd, fcntl.F_SETFL, flag | os.O_NONBLOCK)

        buf = b''
        while True:
            try:
                chunk = f.read(1024)
                if chunk:
                    buf += chunk
            except (BlockingIOError, TypeError):
                pass

            last_dist = None
            while True:
                idx = buf.find(PATTERN)
                if idx == -1 or len(buf) - idx < 40:
                    break
                pkt      = buf[idx:idx+40]
                buf      = buf[idx+1:]
                last_dist = int.from_bytes(pkt[27:31], 'little')

            now = time.time()

            if last_dist is not None:
                if last_dist == AWAY_SENTINEL:
                    consecutive_away += 1
                    if consecutive_away >= AWAY_COUNT_LIMIT:
                        if not confirmed_away:
                            confirmed_away = True
                            dist_history.clear()
                            last_active = None
                            print("AWAY confirmed → locking", flush=True)
                            if not is_locked:
                                lock()
                                is_locked = True
                    time.sleep(0.2)
                    continue

                consecutive_away = 0

                if confirmed_away:
                    confirmed_away = False
                    dist_history.clear()
                    last_active = now
                    print(f"dist={last_dist:5d}mm  returned → unlocking", flush=True)
                    if is_locked:
                        unlock()
                        is_locked = False
                    dist_history.append(last_dist)
                    time.sleep(0.2)
                    continue

                dist_history.append(last_dist)

                if len(dist_history) < WINDOW // 2:
                    last_active = now
                    time.sleep(0.2)
                    continue

                sd             = stddev(list(dist_history))
                person_present = sd >= VARIANCE_THRESHOLD

                if person_present:
                    last_active = now

                if last_active is None:
                    last_active = now

                still_for = now - last_active
                print(f"dist={last_dist:5d}mm  stddev={sd:.1f}mm  still={still_for:.1f}s  "
                      f"{'PRESENT' if person_present else 'still'}", flush=True)

                if not is_locked and still_for >= AWAY_TIMEOUT:
                    lock()
                    is_locked = True

            time.sleep(0.2)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\nDaemon stopped.", flush=True)
        sys.exit(0)
