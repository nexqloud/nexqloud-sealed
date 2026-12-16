# Measured sealed-vault initrd: deploy notes

T1 replaces the container vault (`nerdctl run` + Kata image) with a QEMU SNP
guest booted from the measured initrd built by `.github/workflows/sealed-vault-initrd.yml`
(`build-vault.sh`). The vault binary, `/init` and the pinned CA bundle are inside
the launch digest, so any vault code change yields a new measurement.

## Bundle (from the workflow artifact)

- `sealed-vault-initrd.img`, `vmlinuz`, `AMDSEV.fd`, `kernel-cmdline.txt`
- `expected-measurement.txt`, `MANIFEST.txt` (+ `.sigstore.json` on push runs)

## Boot on a nanoserver (test guest beside the running container)

1. Copy the bundle to `/opt/sealed-vault-initrd/`.
2. Build an env disk from the vault's env file (`NEXQLOUD_*` only) plus network:
   `NEXQLOUD_NET_IP=192.168.122.50/24`, `NEXQLOUD_NET_IFACE=eth0`,
   `NEXQLOUD_NET_GW=192.168.122.1`, `NEXQLOUD_NET_DNS=1.1.1.1`.
3. Attach a TAP to the host's existing NAT bridge (`nat_virbr0`) and start QEMU
   (`/opt/kata/bin/qemu-system-x86_64`) with the SNP object (`sev-snp-guest`,
   `policy=196608`) and `-drive ...,serial=nexqloud-env` for the env disk.
4. The serial log must show `SEALED_MEASUREMENT <hex>` equal to
   `expected-measurement.txt`, then `sealed-vault ready (dev=false, measurement=…)`.

## Verified 2026-12-16 (measurement `c0e585df…`)

- `/attest?nonce` verified: real AMD chain, debug off, measurement on the list, signing+seal keys bound.
- A v2 envelope sealed to the guest's seal_pubkey was pushed via `/v1/keys`,
  a stand-in and allow rule set, and a `/gate` call to `httpbin.org/post`
  returned 200 with the real key injected and a signed `X-Gate-Receipt`.
- The swap receipt verified offline (signature, hardware chain, key binding,
  measurement consistent, `code_legit` against the published measurement).

## Still to do before cutover

- Replace the manual launch with a supervised unit (restart-on-failure, log
  capture, fixed host ports) — the vault stops being a `nerdctl run` container.
- Edge route change if the guest IP/port replaces the container backend.
- Ships together with T3 (seeds and gate CA/TLS keys born in the chip) and T6
  (old→new handoff) as the first measured release; keys get re-entered once.
