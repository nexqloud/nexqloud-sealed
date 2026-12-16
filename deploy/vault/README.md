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
| `GET /health` | — | `{status}` |
| `GET /attest` | — | SEV-SNP report + cert chain + `seal_pubkey` + `signing_pubkey` + `measurement` (CORS `*`) |
| `POST /v1/keys` | `{account_id, service, ciphertext}` | `{key_id}` — `ciphertext` is the base64 ECDH envelope sealed to `seal_pubkey`, stored as-is and unwrapped on swap |
| `POST /v1/rules` | `{account_id, rule}` | 204 — the account's active rule set (YAML), stored plaintext |
| `POST /v1/standins` | `{account_id, standin_key}` | 204 — registers a stand-in key → account |
| `ANY /gate` | headers `X-API-Key` (stand-in), `X-Gate-Host`, `X-Gate-Path` + body | the upstream response + `X-Gate-Receipt` (the signed receipt) |

`ciphertext` is base64. The real key never reaches the vault's HTTP layer as
plaintext; it is opened, used, and zeroized inside the TEE.

## Runtime requirements

- `CAP_SYS_ADMIN` — ConfigFS mount
- `CAP_MKNOD` — `/dev/sev-guest` node (or `--privileged`)

```bash
nerdctl pull ghcr.io/nexqloud/nexqloud-sealed/sealed-vault:stage

nerdctl run -d --name sealed-vault \
  --runtime io.containerd.run.kata-qemu-snp.v2 \
  --annotation io.kubernetes.cri.image-name=ghcr.io/nexqloud/nexqloud-sealed/sealed-vault:stage \
  --cap-add SYS_ADMIN --cap-add MKNOD \
  -p 8080:8080 \
  -e NEXQLOUD_OPERATOR_SEED=<32-byte hex> \
  ghcr.io/nexqloud/nexqloud-sealed/sealed-vault:stage
```

The `io.kubernetes.cri.image-name` annotation is required: the SNP runtime runs
with `shared_fs = "none"`, so Kata pulls the image inside the guest and needs that
annotation to know which image to pull. (Kubernetes sets it automatically; nerdctl
does not.)

Set `NEXQLOUD_DEV=1` to run without SEV-SNP (deterministic dev chip/seed and no
attestation) for local development.

## TLS

Plain HTTP is the dev posture. For a real deployment, serve HTTPS with the vault's
own server cert (the edge L4-passthroughs it). There is no client-certificate
requirement: the old `/v1/swap` mTLS hop went away when the door moved into the
gate; the door authenticates by the stand-in key (`X-API-Key`), not mTLS.

| Env | Role |
|-----|------|
| `NEXQLOUD_VAULT_TLS_CERT` | the vault's HTTPS server cert (PEM) |
| `NEXQLOUD_VAULT_TLS_KEY` | the server cert's private key (PEM) |
| `NEXQLOUD_VAULT_CLIENT_CA` | unused for mTLS now; kept only if a future client-cert path is added |

Generate the PKI with `scripts/gen-vault-certs.sh <out-dir> <public-hostname> [nebula-ip]` — it
emits `ca.pem`, `vault-server.{pem,key}`, and `das-client.{pem,key}`. The hostname goes into the
server cert's SAN and must be the name clients dial (e.g. `vault.das-dev.dcptunnel.net`) or TLS
hostname verification fails.

## Trust tiers (CI)

`.github/workflows/vault-image.yml` builds and pushes
`ghcr.io/nexqloud/nexqloud-sealed/sealed-vault`, then keyless-cosign signs the
OCI digest into Rekor.

| Git ref | Environment | Floating tag | Immutable |
|---------|-------------|--------------|-----------|
| `stage` | staging | `:stage` | `:sha-<commit>` |
| `main` | production | `:latest` | `:sha-<commit>` |
| `v*` tags | production | `:latest` + semver | `:sha-<commit>` |

## Control endpoints are protected

The gate's control endpoints (`/v1/*` and the legacy `/gate` door) require a
shared secret in the `X-Control-Token` header (or `Authorization: Bearer`):

- `NEXQLOUD_CONTROL_TOKEN` — the secret; when unset the endpoints refuse with 503.
- `NEXQLOUD_VAULT_CONTROL_ADDR` — optional second listen address for the control
  routes. Set it to the internal/overlay address so the edge never routes the
  control endpoints; leave it empty to keep them on the main listener (still
  token-protected).

The control plane sends the same value from `GATE_TOKEN`.
