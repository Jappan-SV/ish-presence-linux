# Intel ISH Presence Detection on Linux
### Reverse-engineered human presence detection for the Lenovo IdeaPad Slim 5 Gen 9 (and likely other Intel Core Ultra laptops)

> **No driver. No docs. Just raw hex and stubbornness.**

---

## Background

Windows laptops with Intel Core Ultra processors ship with **Human Presence Detection (HPD)**, a feature that locks the screen when you walk away and wakes it when you return, powered by a built-in ToF (Time-of-Flight) sensor managed by Intel's ISH (Integrated Sensor Hub).

On Linux, this feature is completely absent. No driver exposes it. No documentation describes the packet format. This guide documents how we reverse-engineered the sensor from scratch on a **Lenovo IdeaPad Slim 5 Gen 9 (14IMH9)** running Ubuntu, and built a working presence daemon that locks and unlocks the screen automatically.

---

## Hardware

- **Laptop**: Lenovo IdeaPad Slim 5 Gen 9 (14IMH9)
- **CPU**: Intel Core Ultra 5 125H
- **Sensor**: Intel ISH-connected presence/ToF sensor (HID usage `0x200001`)
- **OS**: Ubuntu 24.04

This likely works on other Intel Core Ultra laptops that use the ISH sensor hub. The sensor hub device ID is `8087:0AC2`.

---

## How We Found It

### Step 1: Confirm ISH is loaded

```bash
lsmod | grep ish
```

Expected output includes `intel_ishtp`, `intel_ish_ipc`, `intel_ishtp_hid`. If these aren't present, the ISH is not supported on your kernel.

### Step 2: Find the sensor hub HID device

```bash
sudo dmesg | grep -i "hid\|sensor"
```

Look for a line like:
```
hid-sensor-hub 001F:8087:0AC2.0004: hidraw3: SENSOR HUB HID v2.00 Device [hid-ishtp 8087:0AC2]
```

This tells you the sensor hub is on `/dev/hidraw3` (the number may differ on your system).

### Step 3: Check what sensors are enumerated

```bash
ls /sys/bus/platform/devices/ | grep HID-SENSOR
```

You'll see entries like:
```
HID-SENSOR-200001.1.auto   ← presence sensor (no driver bound)
HID-SENSOR-2000e1.2.auto   ← other sensors (hid_sensor_custom)
HID-SENSOR-2000e1.3.auto
HID-SENSOR-2000e1.4.auto
```

`HID-SENSOR-200001` is the presence/ToF sensor. It has **no Linux driver**. Its uevent shows no `DRIVER=` line.

### Step 4: Read raw data from hidraw

```bash
sudo python3 - << 'EOF'
import sys
with open('/dev/hidraw3', 'rb') as f:
    while True:
        data = f.read(64)
        if data:
            print(' '.join(f'{b:02x}' for b in data))
            sys.stdout.flush()
EOF
```

Move in front of and away from the sensor. Data appears when you move.

### Step 5: Find the packet structure

Reading a large chunk and searching for repeating patterns:

```python
data = f.read(4096)
pattern = bytes([0x02, 0x02, 0x06])
# packets repeat every 525 bytes
# presence summary packets start with 0x02 0x02 0x06
```

**Packet structure (presence summary, report ID `0x02`):**

| Offset | Size | Description |
|--------|------|-------------|
| 0 | 1 | Report ID (`0x02`) |
| 1-2 | 2 | `0x02 0x06` (packet type marker) |
| 3-26 | 24 | Timestamp and metadata |
| 27-30 | 4 | **Distance in mm (little-endian uint32)** |
| 31-32 | 2 | Confidence/secondary value |

**Key discovery**: when no person is detected, distance is always `0x05DC` = **1500mm** (the sentinel value). When a person is present, distance is their actual distance from the sensor in millimeters.

---

## The Daemon

### How it works

Rather than a simple presence/absence check (which gets confused by chairs, bags, and other static objects), the daemon uses **standard deviation over a rolling window** of distance readings.

- A **person** sitting normally produces stddev ~15-50mm from breathing, micro-movements, and posture shifts.
- A **static object** (chair, bag, wall) produces stddev ~0-3mm.
- **Confirmed absence** (5+ consecutive 1500mm readings) triggers an immediate lock.
- **Return detection** unlocks immediately on the first non-1500 reading after confirmed absence.

### Installation

**1. Install the script:**

```bash
curl -o ~/presence_daemon.py https://raw.githubusercontent.com/YOUR_USERNAME/ish-presence-linux/main/presence_daemon.py
```

Or copy the script below manually.

**2. Find your hidraw device:**

```bash
sudo dmesg | grep "SENSOR HUB HID"
# look for hidrawN in the output
```

Edit `HIDRAW_DEVICE` in the script if it's not `hidraw3`.

**3. Set up udev rule** (so it runs without sudo):

```bash
sudo tee /etc/udev/rules.d/99-ishtp-presence.rules << 'EOF'
SUBSYSTEM=="hidraw", ATTRS{idVendor}=="8087", ATTRS{idProduct}=="0ac2", MODE="0660", GROUP="plugdev"
EOF

sudo udevadm control --reload-rules
sudo udevadm trigger
sudo usermod -aG plugdev $USER
```

Log out and back in for the group to take effect.

**4. Install as a systemd service:**

```bash
sudo tee /etc/systemd/system/presence-lock.service << 'EOF'
[Unit]
Description=Intel ISH Presence Detection Lock Daemon
After=graphical-session.target
Wants=graphical-session.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 /home/YOUR_USERNAME/presence_daemon.py
Restart=on-failure
RestartSec=3
User=YOUR_USERNAME
Environment=DISPLAY=:0
Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus

[Install]
WantedBy=graphical-session.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable presence-lock.service
sudo systemctl start presence-lock.service
```

Replace `YOUR_USERNAME` with your actual username.

---

## The Script

```python
import subprocess, sys, time, os, fcntl
from collections import deque

HIDRAW_DEVICE = '/dev/hidraw3'   # change if needed
PATTERN = bytes([0x02, 0x02, 0x06])
AWAY_SENTINEL = 1500
AWAY_TIMEOUT = 20          # seconds of low variance before locking
VARIANCE_THRESHOLD = 8     # mm stddev needed to count as person present
WINDOW = 40                # readings in rolling window (~8 seconds)
AWAY_COUNT_LIMIT = 5       # consecutive 1500mm readings to confirm absence
USERNAME = os.getenv('SUDO_USER', os.getenv('USER', 'user'))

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

is_locked = False
dist_history = deque(maxlen=WINDOW)
last_active = None
consecutive_away = 0
confirmed_away = False

print("Presence daemon started.", flush=True)

with open(HIDRAW_DEVICE, 'rb') as f:
    fd = f.fileno()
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
            pkt = buf[idx:idx+40]
            buf = buf[idx+1:]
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
                        print("dist= AWAY  (confirmed) → locking", flush=True)
                        if not is_locked:
                            lock()
                            is_locked = True
                continue

            consecutive_away = 0

            if confirmed_away:
                confirmed_away = False
                dist_history.clear()
                last_active = now
                print(f"dist={last_dist:5d}  returned → unlocking", flush=True)
                if is_locked:
                    unlock()
                    is_locked = False
                dist_history.append(last_dist)
                continue

            dist_history.append(last_dist)

            if len(dist_history) < WINDOW // 2:
                last_active = now
                continue

            sd = stddev(list(dist_history))
            person_detected = sd >= VARIANCE_THRESHOLD

            if person_detected:
                last_active = now

            if last_active is None:
                last_active = now

            still_for = now - last_active

            if not is_locked and still_for >= AWAY_TIMEOUT:
                lock()
                is_locked = True

        time.sleep(0.2)
```

---

## Tuning

| Parameter | Default | Description |
|-----------|---------|-------------|
| `AWAY_TIMEOUT` | 20s | How long to wait with low movement before locking |
| `VARIANCE_THRESHOLD` | 8mm | Minimum stddev to count as person present |
| `AWAY_COUNT_LIMIT` | 5 | Consecutive 1500mm readings to confirm you've left |
| `WINDOW` | 40 | Rolling window size for stddev calculation |

If it locks too quickly while you're sitting still, increase `AWAY_TIMEOUT` or decrease `VARIANCE_THRESHOLD`. If it doesn't detect your absence, decrease `AWAY_COUNT_LIMIT`.

---

## Limitations

- **Auto-unlock requires no password or uses PAM face auth** ([howdy](https://github.com/boltgolt/howdy) works well for this)
- **hidraw device number** may change across reboots without the udev rule
- **Wayland sessions** may need `gdbus` instead of `loginctl` for unlock
- The **20s stillness timeout** will eventually lock if you sit completely motionless for a long time

---

## Why This Works

The Intel ISH firmware runs on a dedicated microcontroller and continues processing sensor data regardless of whether the OS has a driver for it. The `hid-sensor-hub` driver enumerates the hub and creates `/dev/hidraw3`, which gives raw read access to all sensor reports. The presence sensor happens to be one of those reports, just undocumented.

The `0x200001` HID usage page is vendor-defined by Intel for HPD. Without Intel publishing the spec, the packet format was determined entirely by observing how the bytes changed in response to physical presence and absence.

---

## Credits

Reverse engineered by **Jappan** on a Lenovo IdeaPad Slim 5 Gen 9, May 2026.  
No prior documentation existed for this sensor on Linux.

---

## Contributing

If this works on your laptop, open an issue with your device details. Particularly interested in:
- Other Lenovo models with Core Ultra
- HP/Dell/Asus laptops with the same `8087:0AC2` sensor hub
- Whether the hidraw device number and packet offsets are consistent across devices
