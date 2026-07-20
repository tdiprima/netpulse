"""MAC address vendor (OUI) lookup and MAC normalization."""

import logging
import re

logger = logging.getLogger(__name__)

MAC_PATTERN = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

RANDOMIZED_VENDOR = "Randomized (private address)"
UNKNOWN_VENDOR = "Unknown"

# Second nibble of the first octet: bit 1 set means locally administered.
# Modern iOS/Android use these for per-network private MAC addresses.
LOCALLY_ADMINISTERED_NIBBLES = frozenset("2367abef")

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


def normalize_mac(raw_mac: str) -> str:
    """Return a lowercase, zero-padded MAC, or "" if the input is not a MAC.

    BSD/macOS `arp` prints octets with leading zeros stripped ("0:1e:c9:..."),
    which would otherwise break prefix lookups.
    """
    if not raw_mac:
        return ""

    octets = raw_mac.strip().lower().split(":")
    if len(octets) != 6:
        return ""

    padded = []
    for octet in octets:
        if not octet or len(octet) > 2:
            return ""
        padded.append(octet.rjust(2, "0"))

    normalized = ":".join(padded)
    if not MAC_PATTERN.match(normalized):
        return ""
    return normalized


def is_locally_administered(mac_address: str) -> bool:
    """True if the MAC is a locally administered (randomized) address."""
    normalized = normalize_mac(mac_address)
    if not normalized:
        return False
    return normalized[1] in LOCALLY_ADMINISTERED_NIBBLES


def lookup_vendor(mac_address: str) -> str:
    """Map a MAC address to a vendor name using its OUI prefix."""
    normalized = normalize_mac(mac_address)
    if not normalized:
        return UNKNOWN_VENDOR

    # A randomized MAC carries no vendor information at all, so reporting
    # "Unknown" here is misleading — say why it is unknowable.
    if is_locally_administered(normalized):
        return RANDOMIZED_VENDOR

    prefix = normalized[:8]
    vendor = COMMON_VENDORS.get(prefix)
    if vendor is None:
        logger.debug("No vendor match for MAC prefix %s", prefix)
        return UNKNOWN_VENDOR
    return vendor
