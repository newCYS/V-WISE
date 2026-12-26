# Requirements Traceability

Maps each V-WISE objective and design constraint to the implementing repository component and validation scenario.

- **Single-VM nested virtualization fabric**
  - Implementation: `infra/gcp/create.sh`, `infra/gcp/firewall.sh`, `infra/proxmox/install.sh`, `infra/proxmox/create-vms.sh`
  - Diagram: `docs/assets/gcp-nesting.svg`
  - Verification: `docs/02-gcp.md`, `docs/03-proxmox.md` (host reserve `2.5 GB`, committed VMs `13.0 GB`)
- **L3-terminated cloud boundary and VLAN isolation (`10-60`)**
  - Implementation: `infra/proxmox/interfaces.tmpl`, `infra/proxmox/bridges.sh`, `infra/proxmox/nat.sh`, `infra/proxmox/nftables.conf`
  - Diagram: `docs/assets/network.svg`
  - Verification: `docs/04-networking.md`, W-05, W-06
- **Stateful inter-VLAN enforcement and VirtIO offload fix**
  - Implementation: `pfsense/README.md`, `pfsense/rules.yaml`, `pfsense/config-reference.xml.tmpl`, `pfsense/verify.py`
  - Diagram: `docs/assets/firewall-zones.svg`
  - Verification: `pfsense/tests/test_pfsense_rules.py` (offline), W-05, W-06 (live)
- **Two-tier PKI, CRL revocation, and negative test fixtures**
  - Implementation: `pki/init-ca.sh`, `pki/issue-server.sh`, `pki/issue-client.sh`, `pki/revoke-client.sh`, `pki/update-crl.sh`, `pki/make-test-certs.sh`, `pki/verify.sh`
  - Diagram: `docs/assets/pki-chain.svg`
  - Verification: `pki/tests/test_pki.py` (offline OpenSSL), W-01, W-02, W-03, W-11 (live)
- **FreeRADIUS 3.2 EAP-TLS with fail-closed behavior**
  - Implementation: `radius/install.sh`, `radius/eap`, `radius/clients.conf.tmpl`, `radius/authorize`, `radius/logging`, `radius/sites/`
  - Diagram: `docs/assets/eap-tls-flow.svg`
  - Verification: `radius/tests/test_radius_configs.py` (offline), W-01, W-02, W-03, W-04, W-09, W-11 (live)
- **Virtual wireless core and passive `hwsim0` TLS frame sensor**
  - Implementation: `wifi-core/install.sh`, `wifi-core/topology.py`, `wifi-core/hostapd/`, `wifi-core/supplicant/`, `wifi-core/sensor/hwsim_sensor.py`
  - Diagram: `docs/assets/wifi-topology.svg`
  - Verification: `wifi-core/tests/test_wifi_core.py` (offline), W-01 through W-08 (live)
- **Nine-module Python WIDS, FastAPI evidence API (`:8443`), and Grafana (`:3000`)**
  - Implementation: `wids/src/vwise_wids/`, `wids/api/app.py`, `monitoring/grafana/`
  - Diagram: `docs/assets/wids-pipeline.svg`
  - Verification: `wids/tests/` (offline synthetic replay/unit), W-03, W-07, W-08, W-09, W-10, W-12 (live)
- **Deterministic validation and public-repo safety**
  - Implementation: `validation/w01_*.sh`..`w12_*.sh`, `validation/run_all.sh`, `.github/workflows/ci.yml`, `scripts/check_repo.py`
  - Diagram: `docs/assets/validation.svg`
  - Verification: `make validate` (live), `python scripts/check_repo.py` and `gitleaks` (CI)
