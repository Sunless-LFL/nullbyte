from unittest.mock import patch

import pytest
from click.testing import CliRunner

from nullbyte import config
from nullbyte.cli import cli
from nullbyte.utils import geo_ip


@pytest.mark.parametrize("value", [
    "192.0.2.42", "10.0.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1",
    "224.0.0.1", "2001:db8::1", "::ffff:127.0.0.1", "fe80::1%eth0", "bad-ip",
    "172.16.5.4", "198.51.100.7", "203.0.113.45", "::1", "fd00::1", "fe80::1", "",
])
def test_nonpublic_address_never_sent(value):
    geo_ip.lookup.cache_clear()
    with patch.object(geo_ip.requests, "get") as get:
        assert geo_ip.lookup(value) == {}
        get.assert_not_called()


@pytest.mark.parametrize("value", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_public_address_is_eligible(value):
    assert not geo_ip.is_private(value)


def test_disabled_by_default():
    config.reset()
    assert config.DEFAULT_CONFIG["detection"]["geo_ip"]["enabled"] is False


def test_offline_overrides_yaml(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "nullbyte.yml").write_text("detection: {geo_ip: {enabled: true}}")
    log = tmp_path / "auth.log"
    log.write_text("".join(
        f"Dec 12 12:00:{i:02} lab sshd[4321]: Failed password for demo from 8.8.8.8 port 51234 ssh2\n"
        for i in range(12)
    ))
    config.reset()
    try:
        with patch.object(geo_ip, "lookup") as lookup:
            result = CliRunner().invoke(cli, ["analyze", str(log), "--offline", "--format", "minimal"])
            assert result.exit_code == 0, result.output
            assert "HIGH: 1" in result.output
            lookup.assert_not_called()
    finally:
        config.reset()
