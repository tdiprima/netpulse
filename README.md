# NetPulse 📈 

A real-time network monitoring dashboard that discovers devices, tracks bandwidth, and displays active connections — all from a single Python process.

## Your Network Is a Black Box

You know devices are on your network. You don't know which ones, what they're doing, or how much bandwidth they're consuming. Commercial monitoring tools answer these questions, but they cost money, require complex setup, and hide the mechanics behind proprietary interfaces. When something goes wrong — a rogue device, a bandwidth hog, a flapping interface — you're left reading logs you didn't write for a system you don't fully understand.

## See Everything in One Place

NetPulse runs a Flask web server that continuously collects network data and presents it in a live-updating dark-themed dashboard. It combines three Python libraries — Scapy for ARP device scanning, psutil for system-level network statistics, and Flask for the web layer — into a single lightweight tool.

The dashboard auto-refreshes every two seconds and shows:

- **Bandwidth chart** — live upload and download speeds rendered on a canvas graph with rolling 60-point history
- **Device discovery** — ARP scan your subnet to list every device with its IP, MAC address, hardware vendor, and hostname
- **Interface status** — every network interface on the host with its link state, speed, MTU, and assigned addresses
- **Active connections** — all TCP and UDP sockets with local/remote endpoints, connection state, and owning PID
- **Traffic totals** — cumulative bytes and packets sent/received, plus error and drop counters

All data is also available through a REST API, making it easy to integrate with scripts, alerting systems, or other dashboards.

## What It Looks Like

Start the server and open your browser:

```
$ sudo python app.py
2026-07-04 10:15:03 [INFO] __main__: Background bandwidth collection started (interval=1.0s)
2026-07-04 10:15:03 [INFO] __main__: NetPulse starting on 127.0.0.1:5000
```

The dashboard immediately begins displaying bandwidth, interfaces, and connections. Click **Scan** to discover devices on your network:

```
GET  /                     → Live dashboard
GET  /api/bandwidth        → Current upload/download speed (KB/s)
GET  /api/bandwidth/history → Rolling bandwidth history
GET  /api/interfaces       → Network interface details
GET  /api/connections      → Active TCP/UDP sockets
GET  /api/traffic          → Cumulative traffic counters
GET  /api/devices          → Cached device list
POST /api/devices/scan     → Trigger ARP scan and return discovered devices
```

Example API response from `/api/devices/scan`:

```json
{
  "count": 3,
  "devices": [
    {
      "ip": "192.168.1.1",
      "mac": "00:17:c5:a2:b3:c4",
      "vendor": "Cisco",
      "hostname": "gateway.local",
      "last_seen": "2026-07-04 10:15:47"
    },
    {
      "ip": "192.168.1.42",
      "mac": "b8:27:eb:11:22:33",
      "vendor": "Raspberry Pi",
      "hostname": "media-server.local",
      "last_seen": "2026-07-04 10:15:47"
    }
  ]
}
```

## Getting Started

**Prerequisites:** Python 3.10+, a Linux system (Ubuntu, RHEL, or Rocky Linux), and root privileges for ARP scanning and full connection visibility.

**Install dependencies:**

```bash
pip install -r requirements.txt
# or
uv sync
```

**Run the server:**

```bash
sudo python app.py
```

Open `http://127.0.0.1:5000` in your browser.

**Configuration** is handled entirely through environment variables:

| Variable | Default | Description |
|---|---|---|
| `NETPULSE_HOST` | `127.0.0.1` | Bind address |
| `NETPULSE_PORT` | `5000` | Bind port |
| `NETPULSE_NETWORK` | `192.168.1.0/24` | Subnet to scan (auto-detected if default) |
| `NETPULSE_BW_INTERVAL` | `1.0` | Bandwidth sampling interval in seconds |
| `NETPULSE_MAX_HISTORY` | `120` | Maximum bandwidth history data points |
| `NETPULSE_LOG_LEVEL` | `INFO` | Logging verbosity |
| `NETPULSE_DEBUG` | `false` | Flask debug mode |

Example with custom settings:

```bash
NETPULSE_NETWORK="10.0.0.0/24" NETPULSE_PORT=8080 sudo -E python app.py
```

## Built With

- **[Flask](https://flask.palletsprojects.com/)** — web framework and REST API
- **[Scapy](https://scapy.net/)** — ARP packet crafting and network device discovery
- **[psutil](https://github.com/giampaolo/psutil)** — cross-platform system and network statistics
- **HTML5 Canvas** — zero-dependency bandwidth chart rendering

<!-- "pihole" is real device name (Pi-hole DNS ad-blocker, common Raspberry Pi use). Niche jargon -->

<br>
