"""Network device discovery.

Discovery combines three sources, because no single one sees every device:

1. A unicast ping sweep — wakes Wi-Fi power-saving phones and tablets that
   silently drop the broadcast ARP request, and populates the kernel ARP cache.
2. The kernel ARP cache — needs no root and catches anything that replied.
3. Scapy broadcast ARP — fast and authoritative, but only when run as root.

The scanning host is added explicitly: a machine never ARP-replies to its own
probe, so it is structurally invisible to steps 1 and 3.
"""

import ipaddress
import logging
import os
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

import psutil

import arp_cache
import ping_sweep
from config import SCAN_MAX_WORKERS, SCAN_PING_TIMEOUT
from vendors import lookup_vendor

logger = logging.getLogger(__name__)

DEFAULT_NETWORK = "192.168.1.0/24"
HOSTNAME_LOOKUP_WORKERS = 16


def get_local_ip() -> Optional[str]:
    """Return this host's primary IPv4 address, or None if undeterminable."""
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


def _find_interface_for_ip(target_ip: str) -> Optional[str]:
    """Return the interface name that owns the given IPv4 address."""
    try:
        interfaces = psutil.net_if_addrs()
    except OSError as err:
        logger.warning("Could not enumerate interfaces: %s", err)
        return None

    for name, addresses in interfaces.items():
        for address in addresses:
            if address.family == socket.AF_INET and address.address == target_ip:
                return name
    return None


def get_local_mac(local_ip: str) -> str:
    """Return the MAC of the interface holding local_ip, or "" if unknown."""
    interface_name = _find_interface_for_ip(local_ip)
    if interface_name is None:
        return ""

    for address in psutil.net_if_addrs()[interface_name]:
        if address.family == psutil.AF_LINK and address.address:
            return address.address.lower()
    return ""


def _netmask_for_ip(target_ip: str) -> Optional[str]:
    """Return the subnet mask configured on the interface holding target_ip."""
    try:
        interfaces = psutil.net_if_addrs()
    except OSError as err:
        logger.warning("Could not enumerate interfaces: %s", err)
        return None

    for addresses in interfaces.values():
        for address in addresses:
            if address.family == socket.AF_INET and address.address == target_ip:
                return address.netmask
    return None


def guess_network_cidr() -> str:
    """Derive the local network in CIDR form from the primary interface.

    Uses the interface's real netmask rather than assuming /24, and falls back
    to a /24 only when the mask cannot be read.
    """
    local_ip = get_local_ip()
    if local_ip is None:
        return DEFAULT_NETWORK

    netmask = _netmask_for_ip(local_ip)
    if netmask:
        try:
            network = ipaddress.ip_network(f"{local_ip}/{netmask}", strict=False)
            return str(network)
        except ValueError as err:
            logger.warning("Could not build network from %s/%s: %s", local_ip, netmask, err)

    octets = local_ip.split(".")
    return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"


def scan_network_arp(network: str) -> dict[str, str]:
    """Broadcast ARP scan via scapy. Returns {ip: mac}.

    Requires root. Returns {} rather than raising when unavailable, since the
    ping sweep and ARP cache still produce usable results without it.
    """
    if os.geteuid() != 0:
        logger.info("Not root — skipping broadcast ARP, using ping sweep + ARP cache")
        return {}

    try:
        from scapy.all import ARP, Ether, srp
        from scapy.error import Scapy_Exception
    except ImportError:
        logger.warning("Scapy not installed — skipping broadcast ARP scan")
        return {}

    logger.info("Broadcast ARP scanning %s", network)
    discovered: dict[str, str] = {}

    try:
        arp_request = ARP(pdst=network)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        packet = broadcast / arp_request
        answered, _ = srp(packet, timeout=5, retry=2, verbose=False)

        for _sent, received in answered:
            discovered[received.psrc] = received.hwsrc.lower()

        logger.info("Broadcast ARP found %d devices", len(discovered))
    except PermissionError:
        logger.warning("Broadcast ARP needs root — falling back to ping sweep + ARP cache")
    except (OSError, Scapy_Exception) as err:
        logger.error("Broadcast ARP scan failed: %s", err)

    return discovered


def _resolve_hostname(ip_address: str) -> str:
    """Reverse-resolve an IP to a hostname, or "" if it has no PTR record."""
    try:
        return socket.gethostbyaddr(ip_address)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""


def _resolve_hostnames(ip_addresses: list[str]) -> dict[str, str]:
    """Reverse-resolve many IPs concurrently, since each lookup can block."""
    if not ip_addresses:
        return {}

    workers = max(1, min(HOSTNAME_LOOKUP_WORKERS, len(ip_addresses)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        hostnames = pool.map(_resolve_hostname, ip_addresses)
        return dict(zip(ip_addresses, hostnames))


def _filter_to_network(neighbours: dict[str, str], network: str) -> dict[str, str]:
    """Drop neighbour entries that fall outside the scanned network."""
    try:
        parsed_network = ipaddress.ip_network(network, strict=False)
    except ValueError as err:
        logger.warning("Cannot filter neighbours, invalid network %r: %s", network, err)
        return neighbours

    in_network: dict[str, str] = {}
    for ip_address, mac_address in neighbours.items():
        try:
            if ipaddress.IPv4Address(ip_address) in parsed_network:
                in_network[ip_address] = mac_address
        except ipaddress.AddressValueError:
            continue
    return in_network


def _collect_neighbours(network: str) -> dict[str, str]:
    """Gather {ip: mac} from every discovery source, merged and filtered."""
    try:
        ping_sweep.sweep(network, SCAN_PING_TIMEOUT, SCAN_MAX_WORKERS)
    except ValueError as err:
        logger.error("Ping sweep skipped: %s", err)
    except FileNotFoundError:
        logger.error("Ping sweep skipped: ping executable not available")

    neighbours = _filter_to_network(arp_cache.read_neighbours(), network)

    # Scapy results are freshest, so they win on conflict.
    neighbours.update(_filter_to_network(scan_network_arp(network), network))

    return neighbours


def _add_local_host(neighbours: dict[str, str], network: str) -> None:
    """Insert the scanning host, which never answers its own ARP probe."""
    local_ip = get_local_ip()
    if local_ip is None:
        return

    try:
        if ipaddress.IPv4Address(local_ip) not in ipaddress.ip_network(network, strict=False):
            return
    except ValueError as err:
        logger.warning("Could not place local IP %s in %s: %s", local_ip, network, err)
        return

    local_mac = get_local_mac(local_ip)
    if not local_mac:
        logger.warning("Could not determine local MAC for %s", local_ip)
    neighbours[local_ip] = local_mac


def scan_network(network: str) -> list[dict]:
    """Discover devices on the network. Returns device records sorted by IP."""
    neighbours = _collect_neighbours(network)
    _add_local_host(neighbours, network)

    ip_addresses = list(neighbours)
    hostnames = _resolve_hostnames(ip_addresses)
    scanned_at = time.strftime("%Y-%m-%d %H:%M:%S")

    devices = [
        {
            "ip": ip_address,
            "mac": neighbours[ip_address],
            "vendor": lookup_vendor(neighbours[ip_address]),
            "hostname": hostnames.get(ip_address, ""),
            "last_seen": scanned_at,
        }
        for ip_address in ip_addresses
    ]

    logger.info("Discovered %d devices on %s", len(devices), network)
    return sort_devices_by_ip(devices)


def _ip_to_int(ip_str: str) -> int:
    return struct.unpack("!I", socket.inet_aton(ip_str))[0]


def sort_devices_by_ip(devices: list[dict]) -> list[dict]:
    return sorted(devices, key=lambda d: _ip_to_int(d["ip"]))
