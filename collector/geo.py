# Turns attacker IPs into a country and map coordinates for the globe,
# and masks IPs before anything leaves the VM.
#
# Order matters: look up the location with the real IP first, then mask it.
# The masked IP is the only one that ever gets saved for the website.

import ipaddress
import geoip2.database
import geoip2.errors


def mask_ip(ip):
    """Hide the end of an IP: 1.2.3.4 -> 1.2.3.xx, IPv6 keeps only the first 3 blocks."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.version == 4:
        return ".".join(ip.split(".")[:3]) + ".xx"
    blocks = addr.exploded.split(":")[:3]
    return ":".join(b.lstrip("0") or "0" for b in blocks) + "::xx"


def open_db(path):
    """Open the GeoLite2-City database file (the .mmdb from MaxMind)."""
    return geoip2.database.Reader(path)


def locate(reader, ip):
    """Return country + coordinates for an IP, or None if it's private or not in the database."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    # home/office ranges like 192.168.x.x or 10.x.x.x aren't on the map
    if addr.is_private or addr.is_loopback or addr.is_reserved:
        return None
    try:
        r = reader.city(ip)
    except geoip2.errors.AddressNotFoundError:
        return None
    if r.location.latitude is None:
        return None
    return {
        "country": r.country.name or "Unknown",
        "country_code": r.country.iso_code or "",
        # rounded to 1 decimal (about 10 km), the globe doesn't need street level
        "lat": round(r.location.latitude, 1),
        "lon": round(r.location.longitude, 1),
    }