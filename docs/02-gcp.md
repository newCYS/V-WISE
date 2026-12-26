# 02 — GCP Nested-KVM Host Provisioning

**STATUS: UNTESTED** — Scripts were syntax-checked (`bash -n`) and dry-run verified only; not executed against a live GCP project.

![GCP n2-standard-4 nested virtualization host showing Proxmox VE 9, host reserve, and VM 101 to 104 CPU, RAM, and disk allocations](assets/gcp-nesting.svg)
*Nested KVM host layout on GCP `n2-standard-4` showing host reserve and the four guest VMs.*

## Goal

Create the IAP-only SSH firewall rule, Cloud Router, Cloud NAT, and one GCP `n2-standard-4` Debian 13 host with nested virtualization and `canIpForward` enabled (no public IP).

## Run on

Operator workstation (with `gcloud` CLI authenticated).

## Prerequisites

- Completed `docs/01-prerequisites-cost.md` with `.env` populated.
- Active GCP billing account and N2 quota in `GCP_ZONE`.

## Steps

1. Run a dry run first to review every resource to be created:

```bash
bash infra/gcp/create.sh --dry-run
```

2. Create the IAP firewall rule, Cloud Router, Cloud NAT, and nested-KVM VM:

```bash
bash infra/gcp/create.sh
```

3. Connect to the L1 host over IAP (never expose port 22 publicly):

```bash
gcloud compute ssh "$GCP_INSTANCE_NAME" --zone="$GCP_ZONE" --tunnel-through-iap
```

## Expected output

- Firewall rule `vwise-allow-iap-ssh` allows `35.235.240.0/20` to TCP `22` on tag `vwise-l1`.
- Cloud Router `vwise-router` and Cloud NAT `vwise-nat` provide outbound egress without a public IP.
- VM `vwise-pve-l1` runs Debian 13 on `Intel Cascade Lake` with `canIpForward=true` and `nestedVirtualization=true`.

## Verify

Inside the L1 host over IAP SSH:

```bash
grep -cw vmx /proc/cpuinfo
ls -l /dev/kvm
cat /sys/module/kvm_intel/parameters/nested
ip -br a show ens4
```

Expected: VMX count > 0, `/dev/kvm` exists, nested parameter prints `Y`.

## Rollback

Destroy everything cleanly if needed:

```bash
bash infra/gcp/destroy.sh
```

## Common errors

- **Minimum CPU platform unavailable**: Switch `GCP_ZONE` in `.env` to a zone supporting `Intel Cascade Lake`.
- **Missing `/dev/kvm`**: Confirm `--enable-nested-virtualization` was applied and run `sudo modprobe kvm_intel nested=1`.
- **No outbound internet inside L1**: Verify `vwise-router` and `vwise-nat` are attached to the same region as `GCP_ZONE`.
