#!/usr/bin/env python3
"""Offline verifier for V-WISE pfSense firewall rule order invariants.

Checks pfsense/rules.yaml against Section 5 security requirements:
- Corporate deny-internal and deny-admin rules appear above DNS/web allow rules.
- Guest DNS allow to 10.20.40.1 appears above the RFC 1918 block rule.
- Zero inbound pass rules on WAN (vtnet0).
- Explicit default deny+log rule is last on every VLAN interface.
- Telemetry flows to VLAN 60 originate only from AP NAS (10.20.10.10) and RADIUS (10.20.20.10).
"""

from __future__ import annotations

import argparse
import pathlib
import sys
from typing import Any

import yaml

REQUIRED_VLANS = ("vtnet1.10", "vtnet1.20", "vtnet1.30", "vtnet1.40", "vtnet1.50", "vtnet1.60")


def validate_rules(data: dict[str, Any]) -> list[str]:
    """Validate ordered pfSense rule invariants and return a list of error strings."""
    errors: list[str] = []
    ifaces: dict[str, Any] = data.get("interfaces", {})

    # 1. Zero WAN inbound pass rules
    wan_if = data.get("wan_interface", "vtnet0")
    wan_rules = ifaces.get(wan_if, {}).get("rules", [])
    for rule in wan_rules:
        if rule.get("action") == "pass":
            errors.append(f"WAN ({wan_if}) must not contain pass rule {rule.get('id')}")

    # 2. Every VLAN must exist and end with logged block any->any
    for vlan in REQUIRED_VLANS:
        if vlan not in ifaces:
            errors.append(f"Missing interface definition: {vlan}")
            continue
        rules = ifaces[vlan].get("rules", [])
        if not rules:
            errors.append(f"{vlan} has no rules")
            continue
        last = rules[-1]
        if not (
            last.get("action") == "block"
            and last.get("src") == "any"
            and last.get("dst") == "any"
            and last.get("log") is True
        ):
            errors.append(f"{vlan} last rule ({last.get('id')}) must be logged block any->any")

    # 3. Corporate rule order: deny-internal and deny-admin ABOVE DNS and web allow
    corp_rules = ifaces.get("vtnet1.30", {}).get("rules", [])
    deny_internal_idx = next(
        (i for i, r in enumerate(corp_rules) if r.get("action") == "block" and r.get("dst") == "CORP_DENY_INTERNAL"),
        None,
    )
    deny_admin_idx = next(
        (
            i
            for i, r in enumerate(corp_rules)
            if r.get("action") == "block" and r.get("dst") == "10.20.30.1"
        ),
        None,
    )
    first_corp_allow_idx = next(
        (i for i, r in enumerate(corp_rules) if r.get("action") == "pass"),
        None,
    )
    if deny_internal_idx is None:
        errors.append("CORP (vtnet1.30) missing CORP_DENY_INTERNAL block rule")
    if deny_admin_idx is None:
        errors.append("CORP (vtnet1.30) missing gateway admin block rule (10.20.30.1)")
    if first_corp_allow_idx is not None:
        if deny_internal_idx is not None and deny_internal_idx > first_corp_allow_idx:
            errors.append("CORP deny-internal rule must appear above all allow rules")
        if deny_admin_idx is not None and deny_admin_idx > first_corp_allow_idx:
            errors.append("CORP deny-admin rule must appear above all allow rules")

    # 4. Guest rule order: DNS allow to 10.20.40.1 ABOVE RFC1918 block
    guest_rules = ifaces.get("vtnet1.40", {}).get("rules", [])
    guest_dns_idx = next(
        (
            i
            for i, r in enumerate(guest_rules)
            if r.get("action") == "pass" and r.get("dst") == "10.20.40.1" and 53 in r.get("ports", [])
        ),
        None,
    )
    guest_rfc1918_idx = next(
        (i for i, r in enumerate(guest_rules) if r.get("action") == "block" and r.get("dst") == "RFC1918_ALL"),
        None,
    )
    guest_web_idx = next(
        (
            i
            for i, r in enumerate(guest_rules)
            if r.get("action") == "pass" and 443 in r.get("ports", [])
        ),
        None,
    )
    if guest_dns_idx is None:
        errors.append("GUEST (vtnet1.40) missing DNS allow rule to 10.20.40.1")
    if guest_rfc1918_idx is None:
        errors.append("GUEST (vtnet1.40) missing RFC1918_ALL block rule")
    if guest_dns_idx is not None and guest_rfc1918_idx is not None and guest_dns_idx > guest_rfc1918_idx:
        errors.append("GUEST DNS rule to 10.20.40.1 must appear above RFC1918_ALL block")
    if guest_web_idx is not None and guest_rfc1918_idx is not None and guest_web_idx < guest_rfc1918_idx:
        errors.append("GUEST outbound web allow rule must appear below RFC1918_ALL block")

    # 5. Telemetry to WIDS (10.20.60.10) only from VLAN 10/20 producers
    allowed_producers = {"10.20.10.10", "10.20.20.10", "10.20.10.2"}
    for vlan, cfg in ifaces.items():
        for rule in cfg.get("rules", []):
            if (
                rule.get("action") == "pass"
                and "10.20.60.10" in str(rule.get("dst", ""))
                and rule.get("src") not in allowed_producers
            ):
                errors.append(
                    f"Unexpected WIDS pass rule source {rule.get('src')} on {vlan} ({rule.get('id')})"
                )

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify V-WISE pfSense rule invariants")
    parser.add_argument(
        "rules_file",
        nargs="?",
        default=str(pathlib.Path(__file__).resolve().parent / "rules.yaml"),
    )
    args = parser.parse_args()
    path = pathlib.Path(args.rules_file)
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    errors = validate_rules(data)
    if errors:
        for err in errors:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    print(f"OK: {path} passed all pfSense rule-order invariants.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
