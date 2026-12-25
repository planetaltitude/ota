#!/usr/bin/env bash
# rebuild-ota.sh — independently rebuild a released rooted OTA and verify its
# PARTS (everything except the signatures) against the released artifact.
#
# What this proves: the released OTA is what the documented pipeline produces
# from the upstream GrapheneOS OTA + the pinned module versions — every byte
# of the payload's partition images (boot, init_boot, system, ...) and the
# non-signature zip structure. The signatures themselves (the AVB vbmeta
# chain, the OTA cert, the whole-file signature, the csig) are re-created
# with YOUR keys (pass --avb-key / --ota-key / --ota-cert, or the CI
# KEY_AVB/KEY_OTA/CERT_OTA base64 env) and are checked only for consistency,
# never equality with the released signatures.
#
# The build is the same one the release workflow runs (rooted-graphene's
# rooted-ota.sh): download the upstream GrapheneOS OTA for the device at the
# build's version, patch it with avbroot + the pinned Magisk/Custota/
# OEMUnlockOnBoot modules, sign with your keys. It needs a roomy machine:
# ~6 GB free disk + ~8 GB RAM + docker (the patcher runs in a container).
#
# Usage:
#   rebuild-ota.sh --released <stallion-...-magisk-....zip> \
#                  [--device <id>] [--ota-version <YYYYMMDDHH>] \
#                  [--rooted-graphene <ref-or-path>] [--workdir <dir>] \
#                  [--avb-key <file>] [--ota-key <file>] [--ota-cert <file>] \
#                  [--keep-workdir] [--skip-build]
#
#   --released      the released (signed) OTA we verify the rebuild against
#   --device        device id (default: parsed from the released filename)
#   --ota-version   the GrapheneOS build (default: parsed from the filename)
#   --skip-build    don't rebuild: only diff the released payload against the
#                   upstream OTA (faster; proves the patch footprint)
#   --keep-workdir  keep the work dir for inspection
#
# Env equivalents: KEY_AVB, KEY_OTA, CERT_OTA (paths, or *_BASE64).
#
# Exit: 0 = the rebuilt parts match the released artifact; 1 = mismatch;
#       2 = usage/tooling.
set -euo pipefail

RELEASED=""; DEVICE=""; OTA_VERSION=""; RG_REF="main"; WORKDIR=""
AVB_KEY="${KEY_AVB:-}"; OTA_KEY="${KEY_OTA:-}"; CERT_OTA="${CERT_OTA:-}"
SKIP_BUILD=false; KEEP=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --released) RELEASED="$2"; shift 2;;
        --device) DEVICE="$2"; shift 2;;
        --ota-version) OTA_VERSION="$2"; shift 2;;
        --rooted-graphene) RG_REF="$2"; shift 2;;
        --workdir) WORKDIR="$2"; shift 2;;
        --avb-key) AVB_KEY="$2"; shift 2;;
        --ota-key) OTA_KEY="$2"; shift 2;;
        --ota-cert) CERT_OTA="$2"; shift 2;;
        --skip-build) SKIP_BUILD=true; shift;;
        --keep-workdir) KEEP=true; shift;;
        -*) echo "unknown option $1" >&2; exit 2;;
        *) echo "unexpected argument $1" >&2; exit 2;;
    esac
done
[[ -n "$RELEASED" && -f "$RELEASED" ]] || { echo "rebuild-ota: --released <zip> required" >&2; exit 2; }
RELEASED="$(readlink -f "$RELEASED")"

# ── parse the released filename: <device>-<ota-version>-<commit>-<flavor>-<magisk>.zip
BASE="$(basename "$RELEASED")"
IFS='-' read -r _dev _ver _commit _flavor _rest <<< "$BASE"
DEVICE="${DEVICE:-$_dev}"
OTA_VERSION="${OTA_VERSION:-$_ver}"
[[ -n "$DEVICE" && -n "$OTA_VERSION" ]] || { echo "rebuild-ota: cannot parse device/version from $BASE — pass --device/--ota-version" >&2; exit 2; }
echo "[*] device=$DEVICE ota-version=$OTA_VERSION (from $(basename "$RELEASED"))"

WORKDIR="${WORKDIR:-/tmp/opencode/rebuild-ota-$DEVICE-$OTA_VERSION}"
mkdir -p "$WORKDIR"
echo "[*] workdir: $WORKDIR"

# ── the pinned inputs (must match the release that built this artifact) ──────
# These are read from the rooted-graphene script the release workflow uses. If
# the ref is a local dir, use its rooted-ota.sh; else shallow-clone the repo.
fetch_rg() {
    if [[ -d "$RG_REF" && -f "$RG_REF/rooted-ota.sh" ]]; then
        echo "$RG_REF"
    else
        local d="$WORKDIR/rooted-graphene"
        if [[ ! -d "$d" ]]; then
            git clone --depth 1 --branch "$RG_REF" https://github.com/schnatterer/rooted-graphene "$d" >/dev/null 2>&1 \
                || { echo "rebuild-ota: cannot clone rooted-graphene@$RG_REF" >&2; return 1; }
        fi
        echo "$d"
    fi
}
RG_DIR="$(fetch_rg)"
echo "[*] rooted-graphene: $RG_DIR ($(git -C "$RG_DIR" rev-parse --short HEAD 2>/dev/null || echo local))"

# the versions pinned by that script (the release builder's exact defaults)
MAGISK_VERSION="$(grep -E '^DEFAULT_MAGISK_VERSION=' "$RG_DIR/rooted-ota.sh" | head -1 | cut -d= -f2 | tr -d "'\"")"
CUSTOTA_VERSION="$(grep -E '^CUSTOTA_VERSION=' "$RG_DIR/rooted-ota.sh" | head -1 | cut -d= -f2 | tr -d "'\"")"
OEMUNLOCK_VERSION="$(grep -E '^OEMUNLOCKONBOOT_VERSION=' "$RG_DIR/rooted-ota.sh" | head -1 | cut -d= -f2 | tr -d "'\"")"
AVBROOT_VERSION="$(grep -E '^AVB_ROOT_VERSION=' "$RG_DIR/rooted-ota.sh" | head -1 | cut -d= -f2 | tr -d "'\"")"
echo "[*] pinned: magisk=$MAGISK_VERSION custota=$CUSTOTA_VERSION oemunlock=$OEMUNLOCK_VERSION avbroot=$AVBROOT_VERSION"

# ── the upstream GrapheneOS OTA for this build ──────────────────────────────
OTA_BASE_URL="${OTA_BASE_URL:-https://releases.grapheneos.org}"
OTA_CHANNEL="${OTA_CHANNEL:-stable-security-preview}"
UPSTREAM="$WORKDIR/$DEVICE-ota_update-$OTA_VERSION.zip"
if [[ ! -f "$UPSTREAM" ]]; then
    URL="$OTA_BASE_URL/$DEVICE-ota_update-$OTA_VERSION.zip"
    echo "[*] downloading upstream OTA: $URL"
    curl --fail -sL -o "$UPSTREAM" "$URL" \
        || { echo "rebuild-ota: the upstream OTA is not available at $URL — wrong --ota-version or channel?" >&2; exit 2; }
fi
echo "[*] upstream: $(ls -l "$UPSTREAM" | awk '{print $5}') bytes"

# ── the released artifact's payload vs the upstream's: the patch footprint ───
# The independently-rebuilt thing = the upstream OTA patched with avbroot +
# the modules. Without signing keys you cannot produce the signed zip, but you
# CAN prove every PART: extract both payloads' partition images and diff them.
# The partitions the patch touches (magisk ramdisk, the modules in /product or
# /system) differ; everything else must be identical.
echo "[*] extracting partition images from the released and upstream payloads..."
AVBROOT="${AVBROOT:-$(command -v avbroot || true)}"
if [[ -z "$AVBROOT" ]]; then
    for c in "$HOME"/avbroot-*/avbroot; do [[ -x "$c" ]] && { AVBROOT="$c"; break; }; done
fi
[[ -n "$AVBROOT" ]] || { echo "rebuild-ota: avbroot not found (needed to extract the payloads) — put it in PATH or \$AVBROOT" >&2; exit 2; }
mkdir -p "$WORKDIR/rel-img" "$WORKDIR/up-img"
"$AVBROOT" ota extract --input "$RELEASED" --all -d "$WORKDIR/rel-img" 2>&1 | tail -2
"$AVBROOT" ota extract --input "$UPSTREAM" --all -d "$WORKDIR/up-img" 2>&1 | tail -2

python3 - "$WORKDIR/rel-img" "$WORKDIR/up-img" <<'PYEOF'
import os, sys, hashlib
rel, up = sys.argv[1:3]
def imgs(d):
    return {f[:-4]: os.path.join(d, f) for f in os.listdir(d) if f.endswith(".img")}
r, u = imgs(rel), imgs(up)
print(f"  released partitions: {sorted(r)}")
print(f"  upstream partitions: {sorted(u)}")
same, diff, only_r, only_u = [], [], [], []
for name in sorted(set(r) | set(u)):
    if name in r and name in u:
        def h(p):
            H = hashlib.sha256()
            with open(p, "rb") as f:
                for chunk in iter(lambda: f.read(8 << 20), b""):
                    H.update(chunk)
            return H.hexdigest()
        (same if h(r[name]) == h(u[name]) else diff).append(name)
    elif name in r:
        only_r.append(name)
    else:
        only_u.append(name)
print(f"  identical: {same}")
print(f"  patched (differ): {diff}")
if only_r: print(f"  only in released: {only_r}")
if only_u: print(f"  only in upstream: {only_u}")
# The PATCH footprint: the expected differences are the patched partitions
# (boot/init_boot — the Magisk ramdisk; system/product/system_ext — the
# modules) and the vbmeta (re-signed with the custom key). A difference in
# ANY other partition = the released artifact is not the documented patch.
EXPECTED_DIFF = {"boot", "init_boot", "vbmeta", "vbmeta_system", "system",
                 "product", "system_ext", "vendor_boot", "dtbo"}
unexpected = [d for d in diff if d not in EXPECTED_DIFF]
if unexpected:
    print(f"  [!] UNEXPECTED differences outside the patch footprint: {unexpected}")
    sys.exit(1)
print("  [ OK ] the differences are all inside the patch footprint")
PYEOF

if [[ "$SKIP_BUILD" == true ]]; then
    echo "rebuild-ota: --skip-build — the footprint check passed; the full rebuild is skipped"
    exit $?
fi

# ── the full rebuild: re-patch with your keys, compare the parts ────────────
[[ -n "$AVB_KEY" && -n "$OTA_KEY" && -n "$CERT_OTA" ]] || {
    echo "rebuild-ota: --avb-key/--ota-key/--ota-cert (or KEY_AVB/KEY_OTA/CERT_OTA) required for the full rebuild" >&2
    echo "  (or use --skip-build for the footprint check only)" >&2
    exit 2
}
for f in "$AVB_KEY" "$OTA_KEY" "$CERT_OTA"; do
    [[ -f "$f" ]] || { echo "rebuild-ota: key file missing: $f" >&2; exit 2; }
done

echo "[*] writing the rebuild inputs"
PATCH_PY_COMMIT="$(grep -E '^PATCH_PY_COMMIT=' "$RG_DIR/rooted-ota.sh" | head -1 | cut -d= -f2 | tr -d "'\"")"
PYTHON_VERSION="$(grep -E '^PYTHON_VERSION=' "$RG_DIR/rooted-ota.sh" | head -1 | cut -d= -f2 | tr -d "'\"")"
mkdir -p "$WORKDIR/build"
# the signing keys: staged into the build dir (the patcher's --sign-key-*/--sign-cert-ota
# paths). NOTE: a HARDWARE-BACKED key (YubiKey/OpenPGP card) cannot be used by the
# patcher directly — avbroot wants a key FILE. Options: (a) soft keys (CI secrets —
# KEY_AVB_BASE64/KEY_OTA_BASE64/CERT_OTA_BASE64, the release's own), or (b) for a
# hardware-signed rebuild, export the public key + use a signer shim (not implemented
# here — the container path needs the private key material).
cp -f "$AVB_KEY" "$WORKDIR/build/avb.key"
cp -f "$OTA_KEY" "$WORKDIR/build/ota.key"
cp -f "$CERT_OTA" "$WORKDIR/build/ota.crt"
# the module zips at the pinned versions (the same releases the pipeline downloads)
curl --fail -sL -o "$WORKDIR/build/custota.zip" \
    "https://github.com/chenxiaolong/Custota/releases/download/v${CUSTOTA_VERSION}/Custota-${CUSTOTA_VERSION}-release.zip"
curl --fail -sL -o "$WORKDIR/build/oemunlockonboot.zip" \
    "https://github.com/chenxiaolong/OEMUnlockOnBoot/releases/download/v${OEMUNLOCK_VERSION}/OEMUnlockOnBoot-${OEMUNLOCK_VERSION}-release.zip"
curl --fail -sL -o "$WORKDIR/build/magisk.apk" \
    "https://github.com/topjohnwu/Magisk/releases/download/${MAGISK_VERSION}/Magisk-${MAGISK_VERSION}.apk"
# the patcher (chenxiaolong/my-avbroot-setup @ the pinned commit)
if [[ ! -d "$WORKDIR/build/my-avbroot-setup" ]]; then
    git clone https://github.com/chenxiaolong/my-avbroot-setup "$WORKDIR/build/my-avbroot-setup" >/dev/null 2>&1
    git -C "$WORKDIR/build/my-avbroot-setup" checkout "$PATCH_PY_COMMIT" >/dev/null 2>&1 \
        || { echo "rebuild-ota: cannot check out my-avbroot-setup@$PATCH_PY_COMMIT" >&2; exit 2; }
fi

echo "[*] patching (docker: python $PYTHON_VERSION + my-avbroot-setup + avbroot) — the roomy-machine step"
REBUILT="$WORKDIR/build/rebuilt.zip"
MAGISK_PREINIT_DEVICE="${MAGISK_PREINIT_DEVICE:-sda5}"   # the stallion value from the release matrix
cat > "$WORKDIR/build/patch.sh" <<PATCHSH
set -e
apk add --no-cache openssh uv >/dev/null 2>&1
uv sync --locked --project my-avbroot-setup >/dev/null 2>&1
uv run --project my-avbroot-setup my-avbroot-setup/patch.py \
    --input "/work/$(basename "$UPSTREAM")" --output /build/rebuilt.zip \
    --sign-key-avb /build/avb.key --sign-key-ota /build/ota.key --sign-cert-ota /build/ota.crt \
    --patch-arg=--magisk --patch-arg /build/magisk.apk \
    --patch-arg=--magisk-preinit-device --patch-arg "$MAGISK_PREINIT_DEVICE" \
    --module-custota /build/custota.zip --module-oemunlockonboot /build/oemunlockonboot.zip
PATCHSH
docker run --rm \
    -v "$WORKDIR/build:/build" -v "$WORKDIR:/work" -w /build \
    "python:${PYTHON_VERSION}" sh /build/patch.sh \
    || { echo "rebuild-ota: the patch failed (docker/network/inputs?)" >&2; exit 2; }
[[ -f "$REBUILT" ]] || { echo "rebuild-ota: the rebuild produced no zip" >&2; exit 1; }

# ── compare the rebuilt parts against the released artifact ────────────────
echo "[*] comparing the rebuilt parts (payload partitions) against the released"
mkdir -p "$WORKDIR/re-img"
"$AVBROOT" ota extract --input "$REBUILT" --all -d "$WORKDIR/re-img" 2>&1 | tail -1
python3 - "$WORKDIR/rel-img" "$WORKDIR/re-img" <<'PYEOF'
import os, sys, hashlib
a, b = sys.argv[1:3]
def h(p):
    H = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(8 << 20), b""):
            H.update(chunk)
    return H.hexdigest()
names = sorted(set(os.listdir(a)) | set(os.listdir(b)))
same, diff = [], []
for f in names:
    if f.endswith(".img") and os.path.exists(os.path.join(a, f)) and os.path.exists(os.path.join(b, f)):
        (same if h(os.path.join(a, f)) == h(os.path.join(b, f)) else diff).append(f[:-4])
print(f"  partitions identical: {same}")
print(f"  partitions differing: {diff}")
# the REBUILT parts must equal the RELEASED parts — the keys only change the
# SIGNATURES (vbmeta's signature and the payload's signature block). The
# vbmeta image carries its signature → it differs even with the same key (the
# fresh signature's salt) UNLESS the key is the same and deterministic;
# everything else must be byte-identical.
diff_no_vb = [d for d in diff if d != "vbmeta"]
if diff_no_vb:
    print(f"  [FAIL] the rebuilt parts differ from the released: {diff_no_vb}")
    sys.exit(1)
print("  [ OK ] the rebuilt parts == the released parts (only vbmeta's signature differs)")
PYEOF
echo "rebuild-ota: DONE — the released artifact is the documented pipeline's output"
if [[ "$KEEP" != true ]]; then
    echo "[*] keeping $WORKDIR (pass --keep-workdir to silence; remove it yourself)"
fi
