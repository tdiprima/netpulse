import logging
import socket
import struct
import time
from typing import Optional

logger = logging.getLogger(__name__)

COMMON_VENDORS = {
    "00:50:56": "VMware",
    "00:0c:29": "VMware",
    "00:1a:11": "Google",
    "00:1e:67": "Intel",
    "00:25:00": "Apple",
    "3c:22:fb": "Apple",
    "a4:83:e7": "Apple",
    "ac:de:48": "Apple",
    "f0:18:98": "Apple",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "e4:5f:01": "Raspberry Pi",
    "00:15:5d": "Microsoft Hyper-V",
    "08:00:27": "VirtualBox",
    "52:54:00": "QEMU/KVM",
    "00:1c:42": "Parallels",
    "00:16:3e": "Xen",
    "f8:75:a4": "ASUS",
    "fc:aa:14": "ASUS",
    "00:e0:4c": "Realtek",
    "00:1b:21": "Intel",
    "3c:97:0e": "Intel",
    "00:26:b9": "Dell",
    "18:03:73": "Dell",
    "d4:be:d9": "Dell",
    "70:b3:d5": "Cisco",
    "00:1a:a0": "Dell",
    "2c:f0:5d": "Microsemi",
    "b4:96:91": "Intel",
    "00:23:24": "Cisco",
    "00:17:c5": "Cisco",
    "00:0d:b9": "PC Engines",
    "4c:ed:fb": "ASUSTek",
    "74:d4:35": "GIGA-BYTE",
    "fc:34:97": "ASRock",
    "a8:a1:59": "Hewlett Packard",
    "3c:d9:2b": "Hewlett Packard",
}


def lookup_vendor(mac_address: str) -> str:
    prefix = mac_address[:8].lower()
    vendor = COMMON_VENDORS.get(prefix, "Unknown")
    if vendor == "Unknown":
        logger.debug("No vendor match for MAC prefix %s", prefix)
    return vendor


def get_local_ip() -> Optional[str]:
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1)
        sock.connect(("8.8.8.8", 80))
        local_ip = sock.getsockname()[0]
        sock.close()
        return local_ip
    except OSError as err:
        logger.warning("Could not determine local IP: %s", err)
        return None


def guess_network_cidr() -> str:
    local_ip = get_local_ip()
    if local_ip is None:
        return "192.168.1.0/24"
    octets = local_ip.split(".")
    return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"


def scan_network_arp(network: str) -> list[dict]:
    try:
        from scapy.all import ARP, Ether, srp
    except ImportError:
        logger.error("Scapy not installed — cannot scan network")
        return []

    logger.info("ARP scanning %s", network)
    devices = []

    try:
        arp_request = ARP(pdst=network)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast / arp_request
        # answered, _ = srp(packet, timeout=3, verbose=False)
        answered, _ = srp(packet, timeout=5, retry=2, verbose=False)

        for sent, received in answered:
            mac = received.hwsrc.lower()
            ip_addr = received.psrc
            vendor = lookup_vendor(mac)

            try:
                hostname = socket.gethostbyaddr(ip_addr)[0]
            except (socket.herror, socket.gaierror):
                hostname = ""

            devices.append({
                "ip": ip_addr,
                "mac": mac,
                "vendor": vendor,
                "hostname": hostname,
                "last_seen": time.strftime("%Y-%m-%d %H:%M:%S"),
            })

        logger.info("Found %d devices on %s", len(devices), network)
    except PermissionError:
        logger.error("ARP scan requires root privileges — run with sudo")
    except Exception as err:
        logger.error("ARP scan failed: %s", err)

    return devices


def _ip_to_int(ip_str: str) -> int:
    return struct.unpack("!I", socket.inet_aton(ip_str))[0]


def sort_devices_by_ip(devices: list[dict]) -> list[dict]:
    return sorted(devices, key=lambda d: _ip_to_int(d["ip"]))
