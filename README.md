# Birdhouse

BLE + WiFi device detection system disguised as a birdhouse. Runs on a Raspberry Pi with passive scanning — no cameras, no video, just radio signals.

Detects nearby phones, watches, IoT devices, and laptops via Bluetooth Low Energy advertisements and WiFi probe requests. Classifies known vs unknown devices and alerts on new arrivals.

## Hardware

- Raspberry Pi 3 or 4
- USB WiFi adapter with monitor mode (Alfa AWUS036ACM recommended)
- A birdhouse

## Setup

```bash
pip3 install -r requirements.txt
sudo python3 sentinel.py
```

## Dashboard

The `dashboard/` folder contains a standalone HTML dashboard for visualizing detection data.

## License

MIT
