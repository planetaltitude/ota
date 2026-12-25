#!/usr/bin/env bash
# check-ota.sh — verify a rooted OTA against its Custota csig and the repo's
# AVB root of trust (avb_pkmd.bin). Local files only — no network, no
# full-payload streaming.
#
# Usage:
#   check-ota.sh <ota.zip> [--csig <ota.zip.csig>] [--pkmd <avb_pkmd.bin>]
#                [--avbroot <path-to-avbroot>] [--no-csig-sig]
#
# What it verifies (in order):
#   1. csig signature — the Custota PKCS#7 (SignedData) over the JSON manifest
#      is cryptographically valid under its own embedded signer cert.
#   2. ota vs csig — every zip entry the manifest names (name/offset/size) is
#      present at that exact offset/size and its SHA-256 equals the manifest
#      digest. (payload.bin IS hashed here — the whole file is local.)
#   3. ota vs meta public key — the OTA's vbmeta signature verifies against the
#      repo's avb_pkmd.bin (the AVB root of trust), and the vbmeta's embedded
#      public key is byte-identical to avb_pkmd.bin. THE MEMORY-LIGHT PATH:
#      `avbroot ota extract -p vbmeta` streams ONLY the 8KB vbmeta image out
#      of the payload, then `avbroot avb verify --public-key avb_pkmd.bin`
#      checks its signatures. (The full `avbroot ota verify` unpacks the
#      payload and OOMs a 2GB box. Note: avb_pkmd.bin is the VBmeta key —
#      a DIFFERENT key from the csig/otacert signer CN=avbroot: the csig
#      proves the zip was signed by the OTA signer, the pkmd proves the
#      vbmeta inside came from the root of trust.)
#
# Requires: python3, openssl. avbroot only for step 3 (auto-discovered in PATH,
# ~/avbroot-*/avbroot, or via --avbroot / $AVBROOT; if absent and step 3 is
# requested, the check FAILS loudly — it never silently skips).
#
# Exit: 0 = all checks passed; 1 = a verification failed; 2 = usage/tooling.

set -euo pipefail

OTA=""; CSIG_ARG=""; PKMD_ARG=""; AVBROOT_ARG=""
NO_CSIG_SIG=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --csig) CSIG_ARG="$2"; shift 2;;
        --pkmd) PKMD_ARG="$2"; shift 2;;
        --avbroot) AVBROOT_ARG="$2"; shift 2;;
        --no-csig-sig) NO_CSIG_SIG=true; shift;;
        -*) echo "unknown option $1" >&2; exit 2;;
        *) OTA="$1"; shift;;
    esac
done
if [[ -z "$OTA" ]]; then
    grep '^#   check-ota' "$0" | head -1 >&2
    exit 2
fi
[[ -f "$OTA" ]] || { echo "check-ota: no such file: $OTA" >&2; exit 2; }

CSIG="${CSIG_ARG:-$OTA.csig}"
PKMD="${PKMD_ARG:-$(dirname "$(readlink -f "$0")")/avb_pkmd.bin}"
[[ -f "$CSIG" ]] || { echo "check-ota: csig not found: $CSIG" >&2; exit 2; }
[[ -f "$PKMD" ]] || { echo "check-ota: avb_pkmd.bin not found: $PKMD" >&2; exit 2; }

# avbroot discovery (step 3)
AVBROOT="${AVBROOT_ARG:-${AVBROOT:-}}"
if [[ -z "$AVBROOT" ]]; then
    AVBROOT="$(command -v avbroot 2>/dev/null || true)"
fi
if [[ -z "$AVBROOT" ]]; then
    for c in "$HOME"/avbroot-*/avbroot; do
        [[ -x "$c" ]] && { AVBROOT="$c"; break; }
    done
fi

python3 - "$OTA" "$CSIG" "$PKMD" "$AVBROOT" "$NO_CSIG_SIG" <<'PYEOF'
import sys, os, json, hashlib, struct, subprocess, tempfile

ota, csig, pkmd, avbroot, no_csig_sig = sys.argv[1:6]
no_csig_sig = no_csig_sig == "true"
failures = []

def fail(msg):
    failures.append(msg)
    print(f"  [FAIL] {msg}")

def ok(msg):
    print(f"  [ OK ] {msg}")

print(f"OTA: {ota}")
print(f"csig: {csig}")
print(f"pkmd: {pkmd}")

# ── 1. csig signature (the PKCS#7 over the manifest) ────────────────────────
if no_csig_sig:
    print("  [SKIP] csig signature (--no-csig-sig)")
else:
    try:
        r = subprocess.run(["openssl", "cms", "-verify", "-inform", "DER",
                            "-in", csig, "-noverify", "-out", "/dev/null"],
                           capture_output=True, text=True)
        if r.returncode == 0:
            ok("csig: PKCS#7 signature verifies under its embedded signer cert")
        else:
            fail("csig signature INVALID: " + (r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "openssl error"))
    except FileNotFoundError:
        fail("openssl not found — cannot verify the csig signature")

# ── 2. ota vs csig: the manifest's entry digests ─────────────────────────────
# the csig manifest = the OCTET STRING content inside the PKCS#7 (the JSON).
def csig_manifest(path):
    data = open(path, "rb").read()
    i = data.find(b'{"version"')
    if i < 0:
        raise ValueError("no JSON manifest in the csig")
    # the manifest runs to the closing brace — find via bracket scan
    depth = 0
    for j in range(i, len(data)):
        c = data[j:j+1]
        if c == b'{': depth += 1
        elif c == b'}':
            depth -= 1
            if depth == 0:
                return json.loads(data[i:j+1].decode())
    raise ValueError("unterminated manifest JSON")

try:
    manifest = csig_manifest(csig)
except Exception as e:
    fail(f"csig manifest unreadable: {e}")
    manifest = {"files": []}

total = 0
if manifest.get("files"):
    with open(ota, "rb") as f:
        size = os.path.getsize(ota)
        for ent in manifest["files"]:
            name = ent["name"]; off = ent["offset"]; ln = ent["size"]; want = ent["digest"]
            total += 1
            if off + ln > size:
                fail(f"entry {name}: range {off}+{ln} exceeds file size {size}")
                continue
            f.seek(off)
            h = hashlib.sha256()
            remaining = ln
            good = True
            while remaining > 0:
                chunk = f.read(min(8 * 1024 * 1024, remaining))
                if not chunk:
                    good = False; break
                h.update(chunk)
                remaining -= len(chunk)
            got = h.hexdigest()
            if not good:
                fail(f"entry {name}: short read at offset {off}")
            elif got == want:
                ok(f"entry {name}: digest matches ({ln} bytes)")
            else:
                fail(f"entry {name}: digest MISMATCH got {got} want {want}")
if total == 0:
    fail("csig manifest names no entries — nothing verified")

# ── 3. ota vs meta public key (the AVB root of trust) ────────────────────────
# THE MEMORY-LIGHT PATH (2GB budget): extract ONLY the small vbmeta partition
# out of the payload (streamed, no full unpack), then verify its signatures
# against avb_pkmd.bin and confirm the embedded public key IS the pkmd blob.
if not avbroot:
    fail("avbroot not found (needed for the ota-vs-pkmd vbmeta verify) — pass --avbroot or set AVBROOT")
else:
    tmpdir = tempfile.mkdtemp()
    try:
        r = subprocess.run([avbroot, "ota", "extract", "--input", ota,
                            "-p", "vbmeta", "-d", tmpdir],
                           capture_output=True, text=True)
        vimg = os.path.join(tmpdir, "vbmeta.img")
        if r.returncode != 0 or not os.path.exists(vimg):
            fail("vbmeta extraction from the payload failed: " + (r.stderr.strip()[-200:] if r.stderr.strip() else "?"))
        else:
            vsize = os.path.getsize(vimg)
            # the embedded public key must be byte-identical to avb_pkmd.bin
            info = subprocess.run([avbroot, "avb", "info", "--input", vimg],
                                  capture_output=True, text=True)
            import re as _re
            m = _re.search(r'public_key: "([0-9a-f]+)"', info.stdout)
            pk = bytes.fromhex(m.group(1)) if m else b""
            blob = open(pkmd, "rb").read()
            if pk != blob:
                fail(f"vbmeta public key != avb_pkmd.bin (embedded {len(pk)}B vs pkmd {len(blob)}B)")
            else:
                ok(f"vbmeta public key == avb_pkmd.bin ({vsize}-byte vbmeta, {len(blob)}-byte key blob)")
            # then the signature verification against the root of trust
            r2 = subprocess.run([avbroot, "avb", "verify", "--input", vimg,
                                 "--public-key", pkmd],
                                capture_output=True, text=True)
            if r2.returncode == 0:
                ok("ota vs meta public key: vbmeta signatures verify against avb_pkmd.bin")
            else:
                tail = (r2.stderr or r2.stdout).strip().splitlines()[-3:]
                fail("vbmeta verify against avb_pkmd.bin FAILED: " + " | ".join(tail))
    finally:
        import shutil as _sh
        _sh.rmtree(tmpdir, ignore_errors=True)

print()
if failures:
    print(f"check-ota: FAILED ({len(failures)} problem(s))")
    sys.exit(1)
print("check-ota: ALL CHECKS PASSED")
PYEOF
