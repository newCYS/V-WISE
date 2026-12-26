"""Offline checks for FreeRADIUS 3.2 EAP-TLS configuration templates."""

from __future__ import annotations

import pathlib

RADIUS_DIR = pathlib.Path(__file__).resolve().parents[1]


def test_eap_enforces_tls_crl_and_disables_cache() -> None:
    text = (RADIUS_DIR / "eap").read_text(encoding="utf-8")
    assert "default_eap_type = tls" in text
    assert "check_crl = yes" in text
    assert "check_all_crl = yes" in text
    assert "enable = no" in text
    assert 'virtual_server = "check-eap-tls"' in text
    assert "radius.vwise.local" in text


def test_clients_template_uses_placeholder_and_nas_ip() -> None:
    text = (RADIUS_DIR / "clients.conf.tmpl").read_text(encoding="utf-8")
    assert "ipaddr = 10.20.10.10" in text
    assert "${RADIUS_SHARED_SECRET}" in text
    assert "require_message_authenticator = yes" in text


def test_default_site_binds_auth_vlan_and_fails_closed() -> None:
    text = (RADIUS_DIR / "sites" / "default").read_text(encoding="utf-8")
    assert "ipaddr = 10.20.20.10" in text
    assert "port = 1812" in text
    assert "port = 1813" in text
    assert "reject" in text
    assert "vwise_linelog" in text


def test_logging_outputs_json_events() -> None:
    text = (RADIUS_DIR / "logging").read_text(encoding="utf-8")
    assert "radius.accept" in text
    assert "radius.reject" in text
    assert "TLS-Client-Cert-Common-Name" in text
