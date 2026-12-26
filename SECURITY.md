# Security Policy

## Isolated Lab Scope Only

V-WISE (Virtualized Wireless Infrastructure Security Environment) is strictly a **defensive, isolated laboratory reference implementation**.

- Run every component inside the private virtual lab address space (`10.20.0.0/16` and `172.31.254.0/30`).
- Execute rogue AP, Evil Twin, authentication failure, and policy-violation simulations **only against virtual `mac80211_hwsim` radios** inside `VM-WIFI-CORE`.
- Never attach lab guests directly to physical wireless interfaces, public networks, or `ens4` via Layer 2 bridging.
- Never point validation scripts, scanners, or rogue AP templates at external or third-party networks.

## Secrets and Sensitive Data Hygiene

This repository must never contain:

- Private keys, CA keys, lab-issued certificates, or PKCS#12/PFX bundles
- RADIUS shared secrets, passphrases, password hashes, or API tokens
- Raw pfSense `config.xml` backups or unredacted cloud exports
- GCP project IDs, public IP addresses, SSH keys, or personal identifiers

All secrets are generated locally on the operator machine via `pki/generate-secrets.sh` into a git-ignored `.env` file (`chmod 0600`). Every operational script refuses to run while `CHANGE_ME_` placeholders remain.

## Automated Secret Scanning

Pull requests and pushes to `main` run `gitleaks` across full repository history (`fetch-depth: 0`) alongside `scripts/check_repo.py`.

## Reporting Vulnerabilities

If you discover a security defect in this reference implementation, report it privately through **GitHub Security Advisories** on the repository (do not open a public issue containing exploit details or secret material).
