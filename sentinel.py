#!/usr/bin/env python3
"""
SENTINEL - BLE/WiFi Presence Detection System
Continuously scans for nearby devices, tracks known vs unknown,
alerts when new devices appear, and pushes data to Mirra.

https://github.com/burbabull/sentinel
"""

from bluepy.btle import Scanner, DefaultDelegate
import time
import json
import os
import sys
from datetime import datetime
from collections import defaultdict

# Try to import urllib for Mirra integration
try:
    import urllib.request
    HAS_URLLIB = True
except ImportError:
    HAS_URLLIB = False

# ─── Config ───────────────────────────────────────────────
SCAN_DURATION = 5              # seconds per scan cycle
ALERT_THRESHOLD = -75          # dBm — ignore devices weaker than this
KNOWN_DEVICES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "known_devices.json")
LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sentinel_log.json")

# Mirra integration (set via env vars or config)
MIRRA_API_KEY = os.environ.get("MIRRA_API_KEY", "")
MIRRA_API_URL = os.environ.get("MIRRA_API_URL", "https://api.fxn.world")
MIRRA_WEBHOOK_URL = os.environ.get("MIRRA_WEBHOOK_URL", "")
MIRRA_ENABLED = bool(MIRRA_API_KEY)
MIRRA_COLLECTION = "sentinel_detections"
MIRRA_BATCH_SIZE = 5           # push to Mirra every N events
MIRRA_PUSH_INTERVAL = 30      # or every N seconds, whichever comes first

# MAC OUI lookup (common manufacturers — expand as needed)
OUI_TABLE = {
    "00:1c:c2": "DREO",
    "38:f9:d3": "Apple",
    "3c:22:fb": "Apple",
    "a4:83:e7": "Apple",
    "dc:a6:32": "Raspberry Pi",
    "b8:27:eb": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "28:cd:c1": "Samsung",
    "8c:85:90": "Samsung",
    "ac:23:3f": "Samsung",
    "00:50:b6": "Apple",
    "f0:18:98": "Apple",
    "14:7d:da": "Apple",
}

# ─── Mirra Integration ────────────────────────────────────

def call_mirra(resource_id, method, params={}):
    """Call a Mirra adapter operation."""
    if not MIRRA_ENABLED:
        return None
    try:
        data = json.dumps({
            "resourceId": resource_id,
            "method": method,
            "params": params
        }).encode("utf-8")
        req = urllib.request.Request(
            "{}/api/sdk/v2/resources/call".format(MIRRA_API_URL),
            data=data,
            headers={
                "Content-Type": "application/json",
                "X-API-Key": MIRRA_API_KEY,
            },
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as e:
        print("[MIRRA] Error: {}".format(str(e)))
        return None

def push_detections_to_mirra(records):
    """Batch insert detection records to Mirra data store."""
    if not records:
        return
    result = call_mirra("data", "insertRecords", {
        "collection": MIRRA_COLLECTION,
        "records": records
    })
    if result and result.get("success"):
        print("[MIRRA] Pushed {} records".format(len(records)))
    elif result:
        print("[MIRRA] Push failed: {}".format(json.dumps(result)[:200]))

def trigger_webhook_alert(device_info):
    """Fire a webhook when an unknown device is detected."""
    if not MIRRA_WEBHOOK_URL:
        return
    try:
        data = json.dumps(device_info).encode("utf-8")
        req = urllib.request.Request(
            MIRRA_WEBHOOK_URL,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            pass
        print("[MIRRA] Webhook alert sent")
    except Exception as e:
        print("[MIRRA] Webhook error: {}".format(str(e)))

# ─── Device Helpers ───────────────────────────────────────

class ScanDelegate(DefaultDelegate):
    def __init__(self):
        DefaultDelegate.__init__(self)

def load_known_devices():
    if os.path.exists(KNOWN_DEVICES_FILE):
        with open(KNOWN_DEVICES_FILE, "r") as f:
            return json.load(f)
    return {}

def save_known_devices(devices):
    with open(KNOWN_DEVICES_FILE, "w") as f:
        json.dump(devices, f, indent=2)

def get_manufacturer(mac):
    """Look up manufacturer from MAC OUI prefix."""
    prefix = mac[:8].lower()
    return OUI_TABLE.get(prefix, None)

def get_distance_estimate(rssi):
    if rssi > -55:
        return "close"
    elif rssi > -70:
        return "medium"
    else:
        return "far"

def get_device_name(dev):
    for (adtype, desc, value) in dev.getScanData():
        if desc in ("Complete Local Name", "Short Local Name"):
            return value
    return None

def log_event(event_type, data):
    entry = {
        "timestamp": datetime.now().isoformat(),
        "type": event_type,
        "data": data
    }
    print("[{}] {} — {}".format(
        entry["timestamp"][:19],
        event_type.upper(),
        json.dumps(data)
    ))
    sys.stdout.flush()

    # Append to log file
    log = []
    if os.path.exists(LOG_FILE):
        try:
            with open(LOG_FILE, "r") as f:
                log = json.load(f)
        except:
            log = []
    log.append(entry)
    log = log[-1000:]
    with open(LOG_FILE, "w") as f:
        json.dump(log, f, indent=2)

def build_mirra_record(mac, rssi, name, is_known, label, event_type):
    """Build a record for the Mirra data collection."""
    return {
        "mac": mac,
        "signal_type": "ble",
        "rssi": rssi,
        "device_name": name or "",
        "is_known": is_known,
        "label": label or "",
        "event_type": event_type,
        "manufacturer": get_manufacturer(mac) or "",
        "distance_estimate": get_distance_estimate(rssi),
        "scan_timestamp": datetime.utcnow().isoformat() + "Z"
    }

# ─── Learn Mode ───────────────────────────────────────────

def learn_mode(duration):
    """Scan for the given duration and register all detected devices as known."""
    known = load_known_devices()
    scanner = Scanner().withDelegate(ScanDelegate())

    print("=" * 60)
    print("  SENTINEL — Learn Mode")
    print("  Scanning for {} seconds...".format(duration))
    print("  All detected devices will be registered as known.")
    print("=" * 60)
    print()

    all_devices = {}
    elapsed = 0
    while elapsed < duration:
        scan_time = min(SCAN_DURATION, duration - elapsed)
        devices = scanner.scan(scan_time)
        for dev in devices:
            if dev.rssi < ALERT_THRESHOLD:
                continue
            mac = dev.addr
            name = get_device_name(dev)
            if mac not in all_devices or (name and not all_devices[mac].get("name")):
                all_devices[mac] = {
                    "name": name,
                    "rssi": dev.rssi,
                    "manufacturer": get_manufacturer(mac)
                }
        elapsed += scan_time
        print("  ... {:.0f}s elapsed, {} devices found".format(elapsed, len(all_devices)))
        sys.stdout.flush()

    print()
    print("Detected {} devices:".format(len(all_devices)))
    print()
    for mac, info in sorted(all_devices.items(), key=lambda x: x[1]["rssi"], reverse=True):
        existing_label = known.get(mac, {}).get("label", "")
        mfr = info["manufacturer"] or "unknown"
        name = info["name"] or ""
        print("  {} | {:>4}dBm | {} | {} | {}".format(
            mac, info["rssi"], mfr, name, existing_label or "(unlabeled)"
        ))
    
    print()
    print("Registering all as known devices...")
    for mac, info in all_devices.items():
        if mac not in known:
            known[mac] = {
                "label": info["name"] or "",
                "manufacturer": info["manufacturer"] or "",
                "first_seen": datetime.now().isoformat(),
                "type": "ble"
            }
    save_known_devices(known)
    print("Done. {} total known devices.".format(len(known)))

# ─── Main Loop ────────────────────────────────────────────

def main():
    known = load_known_devices()
    scanner = Scanner().withDelegate(ScanDelegate())

    active_devices = {}
    mirra_buffer = []
    last_mirra_push = time.time()
    scan_count = 0

    print("=" * 60)
    print("  SENTINEL — BLE Presence Detection")
    print("  Monitoring for nearby devices...")
    print("  Known devices: {}".format(len(known)))
    print("  Alert threshold: {} dBm".format(ALERT_THRESHOLD))
    print("  Mirra integration: {}".format("ENABLED" if MIRRA_ENABLED else "DISABLED"))
    if MIRRA_WEBHOOK_URL:
        print("  Webhook alerts: ENABLED")
    print("=" * 60)
    print()
    sys.stdout.flush()

    while True:
        try:
            scan_count += 1
            devices = scanner.scan(SCAN_DURATION)
            now = datetime.now().isoformat()

            current_macs = set()

            for dev in devices:
                if dev.rssi < ALERT_THRESHOLD:
                    continue

                mac = dev.addr
                name = get_device_name(dev)
                is_known = mac in known
                label = known.get(mac, {}).get("label", name)
                current_macs.add(mac)

                if mac not in active_devices:
                    # NEW device appeared
                    active_devices[mac] = {
                        "first_seen": now,
                        "last_seen": now,
                        "rssi": dev.rssi,
                        "name": name,
                        "count": 1,
                        "peak_rssi": dev.rssi
                    }

                    status = "KNOWN" if is_known else ">>> NEW <<<"

                    log_event("device_appeared", {
                        "mac": mac,
                        "name": name,
                        "label": label or "unknown",
                        "rssi": dev.rssi,
                        "manufacturer": get_manufacturer(mac) or "",
                        "status": status
                    })

                    # Build Mirra record
                    mirra_buffer.append(build_mirra_record(
                        mac, dev.rssi, name, is_known, label, "appeared"
                    ))

                    if not is_known:
                        alert_data = {
                            "message": "UNKNOWN DEVICE DETECTED",
                            "mac": mac,
                            "name": name,
                            "rssi": dev.rssi,
                            "distance": get_distance_estimate(dev.rssi),
                            "manufacturer": get_manufacturer(mac) or "unknown",
                            "timestamp": now
                        }
                        log_event("ALERT", alert_data)
                        trigger_webhook_alert(alert_data)
                else:
                    # Update existing
                    active_devices[mac]["last_seen"] = now
                    active_devices[mac]["rssi"] = dev.rssi
                    active_devices[mac]["count"] += 1
                    if dev.rssi > active_devices[mac]["peak_rssi"]:
                        active_devices[mac]["peak_rssi"] = dev.rssi

            # Check for departed devices
            departed = []
            for mac, info in list(active_devices.items()):
                if mac not in current_macs:
                    last = datetime.fromisoformat(info["last_seen"])
                    now_dt = datetime.fromisoformat(now)
                    gone_seconds = (now_dt - last).total_seconds()
                    if gone_seconds > 30:
                        is_known = mac in known
                        label = known.get(mac, {}).get("label", info["name"])
                        log_event("device_departed", {
                            "mac": mac,
                            "label": label or mac,
                            "was_here_for": "{}s".format(int(
                                (datetime.fromisoformat(info["last_seen"]) -
                                 datetime.fromisoformat(info["first_seen"])).total_seconds()
                            )),
                            "scan_count": info["count"]
                        })
                        mirra_buffer.append(build_mirra_record(
                            mac, info["rssi"], info["name"], is_known, label, "departed"
                        ))
                        departed.append(mac)

            for mac in departed:
                del active_devices[mac]

            # Push to Mirra periodically
            time_since_push = time.time() - last_mirra_push
            if mirra_buffer and (len(mirra_buffer) >= MIRRA_BATCH_SIZE or time_since_push >= MIRRA_PUSH_INTERVAL):
                push_detections_to_mirra(mirra_buffer)
                mirra_buffer = []
                last_mirra_push = time.time()

            # Periodic status
            if scan_count % 12 == 0:
                log_event("status", {
                    "active_devices": len(active_devices),
                    "known": sum(1 for m in active_devices if m in known),
                    "unknown": sum(1 for m in active_devices if m not in known),
                    "scans_completed": scan_count,
                    "mirra_buffer": len(mirra_buffer)
                })

        except Exception as e:
            print("[ERROR] Scan failed: {} — retrying...".format(str(e)))
            sys.stdout.flush()
            time.sleep(2)
            os.system("sudo hciconfig hci0 down && sudo hciconfig hci0 up")
            time.sleep(1)

# ─── CLI ──────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--learn":
        duration = int(sys.argv[2]) if len(sys.argv) > 2 else 60
        learn_mode(duration)
    else:
        main()
