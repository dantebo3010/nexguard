"""Offline unit tests for nexguard.ipdetail helpers (issue #46)."""
import ipaddress

import pytest

from nexguard import ipdetail


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("8.8.4.4", "8.8.4.4"),
        ("  8.8.4.4  ", "8.8.4.4"),
        ("::ffff:8.8.4.4", "8.8.4.4"),
        ("2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888"),
        ("192.168.1.5", None),
        ("10.0.0.1", None),
        ("127.0.0.1", None),
        ("::1", None),
        ("not-an-ip", None),
        ("", None),
        (None, None),
        ("x" * 100, None),
    ],
)
def test_norm_only_accepts_global_addresses(raw, expected):
    assert ipdetail._norm(raw) == expected


def test_allowed_matches_same_version_networks(monkeypatch):
    monkeypatch.setattr(
        ipdetail.defense,
        "allowlist",
        lambda: [
            ipaddress.ip_network("8.8.0.0/16"),
            ipaddress.ip_network("2001:4860::/32"),
        ],
    )
    assert ipdetail._allowed("8.8.4.4") is True
    assert ipdetail._allowed("9.9.9.9") is False
    assert ipdetail._allowed("2001:4860:4860::8888") is True
    assert ipdetail._allowed("2606:4700:4700::1111") is False


def _record_block(monkeypatch, *, blockable=True):
    calls = []
    monkeypatch.setattr(ipdetail.defense, "blockable", lambda ip: blockable)
    monkeypatch.setattr(
        ipdetail.defense,
        "block",
        lambda entries, ttl: calls.append((entries, ttl)),
    )
    monkeypatch.setattr(ipdetail.db, "log_event", lambda *args: None)
    return calls


@pytest.mark.parametrize(
    ("ip", "minutes"),
    [
        ("not-an-ip", 60),
        ("8.8.4.4", "abc"),
        ("8.8.4.4", 0),
        ("8.8.4.4", 1441),
    ],
)
def test_block_rejects_invalid_input_without_blocking(monkeypatch, ip, minutes):
    calls = _record_block(monkeypatch)
    ok, _message = ipdetail.block(ip, minutes)
    assert ok is False
    assert calls == []


def test_block_rejects_unblockable_address_without_blocking(monkeypatch):
    calls = _record_block(monkeypatch, blockable=False)
    ok, message = ipdetail.block("192.168.1.5", 60)
    assert ok is False
    assert "engellenemez" in message
    assert calls == []


@pytest.mark.parametrize("minutes", [1, 1440])
def test_block_accepts_boundary_durations(monkeypatch, minutes):
    calls = _record_block(monkeypatch)
    ok, _message = ipdetail.block("8.8.4.4", minutes)
    assert ok is True
    assert calls == [([("8.8.4.4", "elle")], minutes * 60)]
