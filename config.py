import os
import logging

logger = logging.getLogger(__name__)

FLASK_HOST = os.environ.get("NETPULSE_HOST", "127.0.0.1")
FLASK_PORT = int(os.environ.get("NETPULSE_PORT", "5000"))
FLASK_DEBUG = os.environ.get("NETPULSE_DEBUG", "false").lower() == "true"
SECRET_KEY = os.environ.get("NETPULSE_SECRET_KEY", os.urandom(32).hex())

SCAN_NETWORK = os.environ.get("NETPULSE_NETWORK", "192.168.1.0/24")
BANDWIDTH_INTERVAL = float(os.environ.get("NETPULSE_BW_INTERVAL", "1.0"))
MAX_HISTORY_POINTS = int(os.environ.get("NETPULSE_MAX_HISTORY", "120"))

OUI_LOOKUP_ENABLED = os.environ.get("NETPULSE_OUI_LOOKUP", "true").lower() == "true"
