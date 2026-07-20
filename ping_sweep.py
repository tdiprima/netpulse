"""Unicast ICMP sweep used to wake power-saving hosts and populate the ARP cache.

A single broadcast ARP request misses phones and tablets: Wi-Fi power save lets
a sleeping client ignore broadcast frames between DTIM beacons. A unicast ping
addressed to the client is buffered by the access point and delivered on wake,
so the host answers and the kernel records its MAC.
"""

import ipaddress
import logging
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor

logger = logging.getLogger(__name__)

# Guard against someone pointing this at a /8 and forking 16M pings.
MAX_SWEEP_HOSTS = 1024

_IS_LINUX = platform.system() == "Linux"


def _build_ping_command(ip_address: str, timeout_seconds: float) -> list[str]:
    """Build a single-probe ping command for the current platform.

    iputils (Linux) takes -W in seconds; BSD/macOS takes it in milliseconds.
    """
    if _IS_LINUX:
        wait_flag = str(max(1, int(round(timeout_seconds))))
    else:
        wait_flag = str(max(1, int(round(timeout_seconds * 1000))))

    return ["ping", "-c", "1", "-n", "-q", "-W", wait_flag, ip_address]


def list_hosts(network: str) -> list[str]:
    """Return the usable host addresses in a CIDR network.

    Raises ValueError for malformed input or a network too large to sweep.
    """
    try:
        parsed = ipaddress.ip_network(network, strict=False)
    except ValueError as err:
        raise ValueError(f"Invalid network {network!r}: {err}") from err

    if parsed.version != 4:
        raise ValueError(f"Only IPv4 networks are supported, got {network!r}")

    hosts = [str(host) for host in parsed.hosts()]
    if len(hosts) > MAX_SWEEP_HOSTS:
        raise ValueError(
            f"Network {network} has {len(hosts)} hosts, "
            f"above the {MAX_SWEEP_HOSTS} host sweep limit"
        )
    return hosts


def ping_host(ip_address: str, timeout_seconds: float) -> bool:
    """Send one ICMP echo request. Returns True if the host replied."""
    try:
        # Validate before handing the value to a subprocess.
        ipaddress.IPv4Address(ip_address)
    except ipaddress.AddressValueError:
        logger.warning("Refusing to ping invalid address %r", ip_address)
        return False

    command = _build_ping_command(ip_address, timeout_seconds)
    try:
        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_seconds + 2,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return False
    except FileNotFoundError:
        logger.error("ping executable not found — cannot sweep network")
        raise
    except OSError as err:
        logger.warning("ping failed for %s: %s", ip_address, err)
        return False

    return result.returncode == 0


def sweep(network: str, timeout_seconds: float, max_workers: int) -> set[str]:
    """Ping every host in the network concurrently. Returns responding IPs.

    Hosts that stay silent are still useful: the sweep leaves their MAC in the
    kernel ARP cache, which the caller reads afterwards.
    """
    hosts = list_hosts(network)
    logger.info("Ping sweeping %d hosts in %s", len(hosts), network)

    responded: set[str] = set()
    workers = max(1, min(max_workers, len(hosts)))

    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = pool.map(lambda ip: (ip, ping_host(ip, timeout_seconds)), hosts)
            for ip_address, is_alive in results:
                if is_alive:
                    responded.add(ip_address)
    except FileNotFoundError:
        return responded

    logger.info("Ping sweep: %d of %d hosts replied", len(responded), len(hosts))
    return responded
