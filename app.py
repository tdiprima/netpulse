import logging
import os
import threading
import time

from flask import Flask, jsonify, render_template

from config import (
    BANDWIDTH_INTERVAL,
    FLASK_DEBUG,
    FLASK_HOST,
    FLASK_PORT,
    SCAN_NETWORK,
    SECRET_KEY,
)
from monitor import (
    BandwidthTracker,
    format_bytes,
    get_active_connections,
    get_interface_stats,
    get_traffic_totals,
)
from scanner import guess_network_cidr, scan_network_arp, sort_devices_by_ip

logging.basicConfig(
    level=os.environ.get("NETPULSE_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = SECRET_KEY

bandwidth_tracker = BandwidthTracker()
cached_devices: list[dict] = []
devices_lock = threading.Lock()


def bandwidth_collection_loop():
    while True:
        bandwidth_tracker.sample()
        time.sleep(BANDWIDTH_INTERVAL)


def start_background_tasks():
    bw_thread = threading.Thread(target=bandwidth_collection_loop, daemon=True)
    bw_thread.start()
    logger.info("Background bandwidth collection started (interval=%.1fs)", BANDWIDTH_INTERVAL)


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/devices")
def api_devices():
    with devices_lock:
        return jsonify(cached_devices)


@app.route("/api/devices/scan", methods=["POST"])
def api_scan_devices():
    global cached_devices
    network = SCAN_NETWORK
    if network == "192.168.1.0/24":
        network = guess_network_cidr()
    devices = scan_network_arp(network)
    devices = sort_devices_by_ip(devices)
    with devices_lock:
        cached_devices = devices
    return jsonify({"count": len(devices), "devices": devices})


@app.route("/api/bandwidth")
def api_bandwidth():
    latest = bandwidth_tracker.sample()
    return jsonify(latest)


@app.route("/api/bandwidth/history")
def api_bandwidth_history():
    return jsonify(bandwidth_tracker.get_history())


@app.route("/api/interfaces")
def api_interfaces():
    return jsonify(get_interface_stats())


@app.route("/api/connections")
def api_connections():
    connections = get_active_connections()
    return jsonify(connections)


@app.route("/api/traffic")
def api_traffic():
    totals = get_traffic_totals()
    totals["bytes_sent_fmt"] = format_bytes(totals["bytes_sent"])
    totals["bytes_recv_fmt"] = format_bytes(totals["bytes_recv"])
    return jsonify(totals)


if __name__ == "__main__":
    start_background_tasks()
    logger.info("NetPulse starting on %s:%d", FLASK_HOST, FLASK_PORT)
    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=FLASK_DEBUG)
