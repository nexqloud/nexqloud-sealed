#!/usr/bin/env bash
# CI/local builder for the measured sealed-vault initrd.
# The vault binary, the gate CA roots and PID 1 are all inside the measured
# initrd, so any change to the vault code changes the SNP launch measurement.
#
# Reproducible: pinned CA bundle from deploy/vault/ca-certificates.crt, fixed
# mtimes, sorted cpio entries, gzip -n.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
OUT="${OUT:-${ROOT}/out/sealed-vault-initrd}"
STAGE="${OUT}/rootfs"
KATA_VERSION="${KATA_VERSION:-4.0.0}"
VCPU_TYPE="${VCPU_TYPE:-EPYC-v4}"
APPEND="${APPEND:-console=ttyS0 earlyprintk=serial,ttyS0 noreplace-smp}"
GIT_SHA="${GIT_SHA:-unknown}"
RELEASE="${RELEASE:-0}"
SKIP_KATA="${SKIP_KATA:-0}"
FIXED_EPOCH="0"

rm -rf "${STAGE}"
mkdir -p "${OUT}" "${STAGE}/etc/ssl/certs"
cd "${ROOT}"

echo "==> building static sealed-vault (dev mode compiled out)"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -tags sealedprod \
  -ldflags="-s -w -buildid= -X nexqloud-sealed/internal/vault.buildReleaseText=${RELEASE}" -o "${STAGE}/sealed-vault" ./cmd/vault
chmod 0755 "${STAGE}/sealed-vault"

echo "==> building static /init (cmd/sealed-init)"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath \
  -ldflags="-s -w -buildid=" -o "${STAGE}/init" ./cmd/sealed-init
chmod 0755 "${STAGE}/init"

echo "==> embedding pinned CA bundle"
cp -f "${ROOT}/deploy/vault/ca-certificates.crt" "${STAGE}/etc/ssl/certs/ca-certificates.crt"
printf '%s\n' 'hosts: files dns' > "${STAGE}/etc/nsswitch.conf"
printf '%s\n' '127.0.0.1 localhost' '::1 localhost' > "${STAGE}/etc/hosts"

echo "==> normalizing mtimes"
find "${STAGE}" -exec touch -h -d "@${FIXED_EPOCH}" {} +
chmod 0755 "${OUT}" "${STAGE}"

echo "==> packing sealed-vault-initrd.img (reproducible)"
(
  cd "${STAGE}"
  find . -mindepth 1 -printf '%P\0' | LC_ALL=C sort -z | \
    cpio --null -o -H newc --owner 0:0 --reproducible 2>/dev/null | gzip -9n
) > "${OUT}/sealed-vault-initrd.img"

VAULT_HASH=$(sha256sum "${STAGE}/sealed-vault" | awk '{print $1}')
INIT_HASH=$(sha256sum "${STAGE}/init" | awk '{print $1}')
INITRD_HASH=$(sha256sum "${OUT}/sealed-vault-initrd.img" | awk '{print $1}')

MEASUREMENT=""
if [[ "${SKIP_KATA}" != "1" ]]; then
  echo "==> fetching Kata ${KATA_VERSION} SNP firmware + kernel"
  WORK="${OUT}/kata"
  mkdir -p "${WORK}"
  URL="https://github.com/kata-containers/kata-containers/releases/download/${KATA_VERSION}/kata-static-${KATA_VERSION}-amd64.tar.zst"
  if [[ ! -f "${WORK}/kata.tar.zst" ]]; then
    curl -fL --retry 3 -o "${WORK}/kata.tar.zst" "${URL}"
  fi
  tar --zstd -xf "${WORK}/kata.tar.zst" -C "${WORK}" \
    ./opt/kata/share/ovmf/AMDSEV.fd \
    ./opt/kata/share/kata-containers/vmlinuz.container
  TARGET=$(readlink "${WORK}/opt/kata/share/kata-containers/vmlinuz.container")
  tar --zstd -xf "${WORK}/kata.tar.zst" -C "${WORK}" \
    "./opt/kata/share/kata-containers/${TARGET}"
  cp -f "${WORK}/opt/kata/share/ovmf/AMDSEV.fd" "${OUT}/AMDSEV.fd"
  cp -f "${WORK}/opt/kata/share/kata-containers/${TARGET}" "${OUT}/vmlinuz"

  echo "==> predicting launch measurement"
  if [[ ! -d "${OUT}/snp-venv" ]]; then
    python3 -m venv "${OUT}/snp-venv"
    "${OUT}/snp-venv/bin/pip" install -q 'sev-snp-measure==0.0.13'
  fi
  printf '%s\n' "${APPEND}" > "${OUT}/kernel-cmdline.txt"
  "${OUT}/snp-venv/bin/sev-snp-measure" \
    --mode snp --vmm-type QEMU --vcpus 1 --vcpu-type "${VCPU_TYPE}" \
    --ovmf "${OUT}/AMDSEV.fd" --kernel "${OUT}/vmlinuz" \
    --initrd "${OUT}/sealed-vault-initrd.img" --append "${APPEND}" \
    --output-format hex | tee "${OUT}/expected-measurement.txt"
  MEASUREMENT=$(tr -d '\n' < "${OUT}/expected-measurement.txt")
fi

{
  echo "schema=nexqloud-sealed-vault-initrd/1"
  echo "git_sha=${GIT_SHA}"
  echo "release=${RELEASE}"
  echo "kata_version=${KATA_VERSION}"
  echo "vcpu_type=${VCPU_TYPE}"
  echo "vcpus=1"
  echo "append=${APPEND}"
  echo "vault_sha256=${VAULT_HASH}"
  echo "sealed_init_sha256=${INIT_HASH}"
  echo "initrd_sha256=${INITRD_HASH}"
  if [[ -n "${MEASUREMENT}" ]]; then echo "measurement=${MEASUREMENT}"; fi
} | tee "${OUT}/MANIFEST.txt"
echo "OK: vault initrd staged in ${OUT}"
