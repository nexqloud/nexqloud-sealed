# sealed-vault container

Guest image for Kata SNP (`kata-qemu-snp`) — the SealedBox gate's key vault. It
holds customer-sealed real keys and, on an allowed call, decrypts the key inside
the TEE, injects it, forwards over TLS, and signs a receipt.

## Contents

| Path | Role |
|------|------|
| `Dockerfile` | Multi-stage build; bases pinned by digest; static `sealed-vault` + CA roots |
| `entrypoint.sh` | Mounts ConfigFS-TSM, creates `/dev/sev-guest`, `exec`s the vault as PID 1 |

## Endpoints

| Route | Body | Returns |
|-------|------|---------|
| `GET /attest` | — | SEV-SNP report + cert chain + `seal_pubkey` + `signing_pubkey` |
| `POST /v1/keys` | `{account_id, service, ciphertext}` | `{key_id}` — ciphertext is the base64 ECDH envelope sealed to `seal_pubkey` |
| `POST /v1/swap` | `{key_id, method, target_host, path, headers, body}` | `{status, response_headers, response_body, receipt}` |

`ciphertext` and `body` are base64. The real key never reaches the vault's HTTP
layer as plaintext; it is opened, used, and zeroized inside the TEE.

## Runtime requirements

- `CAP_SYS_ADMIN` — ConfigFS mount
- `CAP_MKNOD` — `/dev/sev-guest` node (or `--privileged`)

```bash
make image-vault

nerdctl run -d --name sealed-vault \
  --runtime io.containerd.run.kata-qemu-snp.v2 \
  --cap-add SYS_ADMIN --cap-add MKNOD \
  -p 8080:8080 \
  -e NEXQLOUD_OPERATOR_SEED=<32-byte hex> \
  sealed-vault:local
```

Set `NEXQLOUD_DEV=1` to run without SEV-SNP (deterministic dev chip/seed and no
attestation) for local development.

## Trust tiers (CI)

`.github/workflows/vault-image.yml` builds and pushes
`ghcr.io/nexqloud/nexqloud-sealed/sealed-vault`, then keyless-cosign signs the
OCI digest into Rekor.

| Git ref | Environment | Floating tag | Immutable |
|---------|-------------|--------------|-----------|
| `stage` | staging | `:stage` | `:sha-<commit>` |
| `main` | production | `:latest` | `:sha-<commit>` |
| `v*` tags | production | `:latest` + semver | `:sha-<commit>` |
