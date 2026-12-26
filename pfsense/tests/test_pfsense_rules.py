"""Unit tests for pfSense ordered rule invariants (pfsense/rules.yaml)."""

from __future__ import annotations

import copy
import pathlib
import sys
import xml.etree.ElementTree as ET

import yaml

PFSENSE_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(PFSENSE_DIR) not in sys.path:
    sys.path.insert(0, str(PFSENSE_DIR))

from verify import validate_rules  # noqa: E402


def _load_rules() -> dict:
    return yaml.safe_load((PFSENSE_DIR / "rules.yaml").read_text(encoding="utf-8"))


def test_rules_yaml_passes_all_invariants() -> None:
    data = _load_rules()
    assert validate_rules(data) == []


def test_rejects_corp_allow_above_deny_internal() -> None:
    data = copy.deepcopy(_load_rules())
    corp = data["interfaces"]["vtnet1.30"]["rules"]
    # Move DNS allow above deny-internal
    corp[0], corp[2] = corp[2], corp[0]
    errors = validate_rules(data)
    assert any("CORP deny-internal" in e for e in errors)


def test_rejects_guest_rfc1918_above_dns() -> None:
    data = copy.deepcopy(_load_rules())
    guest = data["interfaces"]["vtnet1.40"]["rules"]
    guest[0], guest[1] = guest[1], guest[0]
    errors = validate_rules(data)
    assert any("GUEST DNS" in e for e in errors)


def test_rejects_wan_inbound_pass() -> None:
    data = copy.deepcopy(_load_rules())
    data["interfaces"]["vtnet0"]["rules"].append(
        {"id": "BAD-1", "action": "pass", "src": "any", "dst": "any", "proto": "tcp", "ports": [443], "log": True}
    )
    errors = validate_rules(data)
    assert any("WAN" in e for e in errors)


def test_config_reference_xml_parses_and_disables_offloads() -> None:
    xml_path = PFSENSE_DIR / "config-reference.xml.tmpl"
    root = ET.parse(xml_path).getroot()
    sys_node = root.find("system")
    assert sys_node is not None
    assert sys_node.find("disablechecksumoffloading") is not None
    assert sys_node.find("disablesegmentationoffloading") is not None
    assert sys_node.find("disablelargereceiveoffloading") is not None
    assert "CHANGE_ME_" in (sys_node.findtext("user/bcrypt-hash") or "")
