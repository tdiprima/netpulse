"""Read the kernel neighbour (ARP) table without requiring root or the `ip` tool.

Primary source is /proc/net/arp, which the Linux kernel always exposes — no
package, no external binary. BSD and macOS have no such file, so those fall
back to parsing `arp -an`.
"""

import ipaddress
import logging
import re
import subprocess

from vendors import normalize_mac

logger = logging.getLogger(__name__)

PROC_NET_ARP = "/proc/net/arp"
ARP_COMMAND_TIMEOUT_SECONDS = 10

# Matches both BSD ("? (10.0.0.1) at 0:1e:c9:... on en0") and
# net-tools ("? (10.0.0.1) at 00:1e:c9:... [ether] on eth0") output.
ARP_LINE_PATTERN = re.compile(
    r"\((?P<ip>\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+(?P<mac>[0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})"
)

NULL_MAC = "00:00:00:00:00:00"
ARP_FLAG_INCOMPLETE = 0x0


def _is_usable_entry(ip_address: str, mac_address: str) -> bool:
    """Reject incomplete, null, broadcast and multicast neighbour entries."""
    if not mac_address or mac_address == NULL_MAC:
        return False
    if mac_address == "ff:ff:ff:ff:ff:ff":
        return False

    try:
        parsed_ip = ipaddress.IPv4Address(ip_address)
    except ipaddress.AddressValueError:
        return False

    return not (parsed_ip.is_multicast or parsed_ip.is_unspecified)


def _read_proc_net_arp() -> dict[str, str]:
    """Parse /proc/net/arp. Returns {} if the file is unavailable."""
    try:
        with open(PROC_NET_ARP, "r", encoding="utf-8") as arp_file:
            lines = arp_file.readlines()
    except FileNotFoundError:
        logger.debug("%s not present — not a Linux host", PROC_NET_ARP)
        return {}
    except OSError as err:
        logger.warning("Could not read %s: %s", PROC_NET_ARP, err)
        return {}

    neighbours: dict[str, str] = {}
    for line in lines[1:]:  # First line is the column header.
        fields = line.split()
        if len(fields) < 4:
            continue

        ip_address, _hw_type, flags, hw_address = fields[0], fields[1], fields[2], fields[3]
        try:
            if int(flags, 16) == ARP_FLAG_INCOMPLETE:
                continue
        except ValueError:
            logger.debug("Skipping ARP line with unparsable flags: %s", line.strip())
            continue

        mac_address = normalize_mac(hw_address)
        if _is_usable_entry(ip_address, mac_address):
            neighbours[ip_address] = mac_address

    return neighbours


def _read_arp_command() -> dict[str, str]:
    """Parse `arp -an` output. Fallback for hosts without /proc/net/arp."""
    try:
        result = subprocess.run(
            ["arp", "-an"],
            capture_output=True,
            text=True,
            timeout=ARP_COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except FileNotFoundError:
        logger.warning("No /proc/net/arp and no `arp` command — cannot read ARP cache")
        return {}
    except subprocess.TimeoutExpired:
        logger.warning("`arp -an` timed out after %ds", ARP_COMMAND_TIMEOUT_SECONDS)
        return {}
    except OSError as err:
        logger.warning("Could not run `arp -an`: %s", err)
        return {}

    if result.returncode != 0:
        logger.warning("`arp -an` exited %d: %s", result.returncode, result.stderr.strip())
        return {}

    neighbours: dict[str, str] = {}
    for line in result.stdout.splitlines():
        match = ARP_LINE_PATTERN.search(line)
        if match is None:
            continue

        ip_address = match.group("ip")
        mac_address = normalize_mac(match.group("mac"))
        if _is_usable_entry(ip_address, mac_address):
            neighbours[ip_address] = mac_address

    return neighbours


def read_neighbours() -> dict[str, str]:
    """Return {ip: mac} for every resolved neighbour the kernel knows about."""
    neighbours = _read_proc_net_arp()
    if not neighbours:
        neighbours = _read_arp_command()

    logger.info("ARP cache holds %d resolved neighbours", len(neighbours))
    return neighbours
