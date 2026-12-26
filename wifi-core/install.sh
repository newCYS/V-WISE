#!/usr/bin/env bash
# STATUS: UNTESTED
# Run on: VM-WIFI-CORE (Ubuntu 22.04 LTS, as root)
# Builds hostapd, wpa_supplicant, and eapol_test (hostap_2_11) with WPA3-SAE, PMF, EAP-TLS, and Suite-B-192,
# then installs Mininet-WiFi with wmediumd and verifies mac80211_hwsim support.
set -euo pipefail

DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    *) echo "Usage: sudo bash wifi-core/install.sh [--dry-run]" >&2; exit 1 ;;
  esac
done

HOSTAP_TAG="${HOSTAP_TAG:-hostap_2_11}"
HOSTAP_DIR="${HOSTAP_DIR:-/usr/local/src/hostap}"
MN_WIFI_DIR="${MN_WIFI_DIR:-/usr/local/src/mininet-wifi}"

run_cmd() {
  echo "+ $*"
  if [[ "$DRY_RUN" -eq 0 ]]; then
    "$@"
  fi
}

if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run as root (sudo)." >&2
  exit 1
fi

run_cmd apt-get update
run_cmd env DEBIAN_FRONTEND=noninteractive apt-get install -y \
  build-essential git pkg-config libnl-3-dev libnl-genl-3-dev libssl-dev \
  python3 python3-pip iw net-tools ethtool tcpdump vlan bridge-utils \
  chrony rsyslog curl "linux-modules-extra-$(uname -r)"

run_cmd modprobe mac80211_hwsim radios=0

if [[ ! -d "$HOSTAP_DIR" ]]; then
  run_cmd git clone https://w1.fi/hostap.git "$HOSTAP_DIR"
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  echo "mac80211_hwsim" > /etc/modules-load.d/vwise.conf
  install -d -m 0755 /etc/vwise /var/lib/vwise/pcap-ring

  cd "$HOSTAP_DIR"
  git fetch --tags
  git checkout "$HOSTAP_TAG"

  cd "$HOSTAP_DIR/hostapd"
  cp defconfig .config
  cat >> .config <<'EOF'
CONFIG_DRIVER_NL80211=y
CONFIG_IEEE80211W=y
CONFIG_IEEE8021X_EAPOL=y
CONFIG_EAP=y
CONFIG_EAP_TLS=y
CONFIG_EAP_SERVER=y
CONFIG_EAP_SERVER_TLS=y
CONFIG_RADIUS_CLIENT=y
CONFIG_SAE=y
CONFIG_SUITEB=y
CONFIG_SUITEB192=y
CONFIG_AP=y
CONFIG_VLAN=y
CONFIG_VLAN_NETLINK=y
CONFIG_FULL_DYNAMIC_VLAN=y
EOF
  make -j"$(nproc)"
  install -m 0755 hostapd hostapd_cli /usr/local/sbin/

  cd "$HOSTAP_DIR/wpa_supplicant"
  cp defconfig .config
  cat >> .config <<'EOF'
CONFIG_DRIVER_NL80211=y
CONFIG_IEEE80211W=y
CONFIG_EAP_TLS=y
CONFIG_SAE=y
CONFIG_SUITEB=y
CONFIG_SUITEB192=y
CONFIG_EAPOL_TEST=y
EOF
  make -j"$(nproc)"
  make -j"$(nproc)" eapol_test
  install -m 0755 wpa_supplicant wpa_cli eapol_test /usr/local/sbin/

  if [[ ! -d "$MN_WIFI_DIR" ]]; then
    git clone https://github.com/intrig-unicamp/mininet-wifi.git "$MN_WIFI_DIR"
  fi
  cd "$MN_WIFI_DIR"
  git rev-parse HEAD > /etc/vwise/mininet-wifi.commit
  bash util/install.sh -Wlnfv

  echo "INFO: Ensuring /usr/local/sbin/hostapd takes precedence"
  [[ "$(command -v hostapd)" == "/usr/local/sbin/hostapd" ]]
else
  echo "+ checkout ${HOSTAP_TAG}, build hostapd + wpa_supplicant + eapol_test with SAE/PMF/EAP-TLS/Suite-B-192"
  echo "+ install into /usr/local/sbin/"
  echo "+ clone Mininet-WiFi into ${MN_WIFI_DIR} and run util/install.sh -Wlnfv"
fi

echo "Done (DRY_RUN=${DRY_RUN})."
