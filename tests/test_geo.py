# Tests for IP masking and location lookup. The lookup tests use a fake
# database so they run without the real MaxMind file.

from types import SimpleNamespace

import geoip2.errors

from collector.geo import locate, mask_ip


class FakeReader:
    """Pretends to be the MaxMind reader for a couple of IPs."""

    def city(self, ip):
        if ip == "8.8.8.8":
            return SimpleNamespace(
                country=SimpleNamespace(name="United States", iso_code="US"),
                location=SimpleNamespace(latitude=37.751234, longitude=-97.822345),
            )
        raise geoip2.errors.AddressNotFoundError(ip)


def test_ipv4_last_part_is_hidden():
    assert mask_ip("179.60.73.33") == "179.60.73.xx"


def test_ipv6_is_cut_down():
    assert mask_ip("2001:0db8:0001:abcd::1") == "2001:db8:1::xx"


def test_garbage_ip_does_not_crash():
    assert mask_ip("not-an-ip") == "unknown"


def test_lookup_gives_country_and_rounded_coords():
    loc = locate(FakeReader(), "8.8.8.8")
    assert loc == {"country": "United States", "country_code": "US", "lat": 37.8, "lon": -97.8}


def test_private_and_unknown_ips_have_no_location():
    assert locate(FakeReader(), "192.168.1.5") is None
    assert locate(FakeReader(), "1.1.1.1") is None
    assert locate(FakeReader(), "179.60.73.xx") is None