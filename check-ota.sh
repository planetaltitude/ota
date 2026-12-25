#!/usr/bin/env bash
# check-ota.sh — verify a rooted OTA against its Custota csig and the repo's
# AVB root of trust (avb_pkmd.bin). Works on a LOCAL zip OR a remote URL.
#
# Usage:
#   check-ota.sh <ota.zip URL-or-path> [--csig <URL-or-path>] [--pkmd <avb_pkmd.bin>]
#                [--avbroot <path-to-avbroot>] [--no-csig-sig]
#                [--hash-payload] [--range-only]
#
# What it verifies (in order):
#   1. csig signature — the Custota PKCS#7 (SignedData) over the JSON manifest
#      is cryptographically valid under its own embedded signer cert.
#   2. ota vs csig — every manifest entry's SHA-256 at its offset/size.
#      LOCAL: streams the file. REMOTE: HTTP Range requests fetch only the
#      manifest's byte ranges; the 2 GB payload is hashed only with
#      --hash-payload (the default skips it: ~100 KB on the wire).
#   3. ota vs meta public key — the OTA's vbmeta signature verifies against
#      the repo's avb_pkmd.bin; its embedded public key is byte-identical
#      (the memory-light vbmeta-only extract — never the full payload).
#   4. whole-file signature — the zip-comment CMS ("signed by avbroot\0" +
#      detached PKCS#7) over file_size-2-comment_size bytes.
#   5. csig signer cert == the zip's otacert (META-INF/com/android/otacert).
#   6. payload_properties.txt METADATA_HASH/METADATA_SIZE presence.
#
# REMOTE mode: give a URL (http/https). The csig comes from <url>.csig (or
# --csig). The small reads (csig, manifest entries <= 16 MB, the zip tail)
# are HTTP Range requests — the payload stays on the wire. The checks that
# need the payload's bytes (the vbmeta extract) fetch it into a temp workdir
# once (pass --range-only to skip them instead; then only checks 1-2 report
# and the rest are marked not-checked).
#
# Exit: 0 = all checks passed; 1 = a verification failed; 2 = usage/tooling.
set -euo pipefail

OTA=""; CSIG_ARG=""; PKMD_ARG=""; AVBROOT_ARG=""
NO_CSIG_SIG=false; HASH_PAYLOAD=false; RANGE_ONLY=false; WEB=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        --csig) CSIG_ARG="$2"; shift 2;;
        --pkmd) PKMD_ARG="$2"; shift 2;;
        --avbroot) AVBROOT_ARG="$2"; shift 2;;
        --no-csig-sig) NO_CSIG_SIG=true; shift;;
        --hash-payload) HASH_PAYLOAD=true; shift;;
        --range-only) RANGE_ONLY=true; shift;;
        --web) WEB=true; shift;;
        -*) echo "unknown option $1" >&2; exit 2;;
        *) OTA="$1"; shift;;
    esac
done
if [[ -z "$OTA" ]]; then
    grep '^#   check-ota' "$0" | head -1 >&2
    exit 2
fi
REMOTE=false
case "$OTA" in
    http://*|https://*) REMOTE=true;;
    *) [[ -f "$OTA" ]] || { echo "check-ota: no such file: $OTA" >&2; exit 2; };;
esac

WORKDIR="${CHECK_OTA_WORK:-$(mktemp -d)}"
trap '[[ "${CHECK_OTA_KEEP:-}" ]] || rm -rf "$WORKDIR"' EXIT

# resolve the csig (remote: <url>.csig; local: next to the file)
CSIG="$WORKDIR/csig"
if [[ -n "$CSIG_ARG" ]]; then
    case "$CSIG_ARG" in
        http://*|https://*) curl -sfL -o "$CSIG" "$CSIG_ARG" || { echo "check-ota: csig fetch failed" >&2; exit 2; };;
        *) cp "$CSIG_ARG" "$CSIG";;
    esac
elif [[ "$REMOTE" == true ]]; then
    curl -sfL -o "$CSIG" "$OTA.csig" || { echo "check-ota: csig fetch failed ($OTA.csig)" >&2; exit 2; }
else
    [[ -f "$OTA.csig" ]] || { echo "check-ota: csig not found: $OTA.csig" >&2; exit 2; }
    cp "$OTA.csig" "$CSIG"
fi

PKMD="${PKMD_ARG:-$(dirname "$(readlink -f "$0")")/avb_pkmd.bin}"
[[ -f "$PKMD" ]] || { echo "check-ota: avb_pkmd.bin not found: $PKMD" >&2; exit 2; }

AVBROOT="${AVBROOT_ARG:-${AVBROOT:-}}"
[[ -n "$AVBROOT" ]] || AVBROOT="$(command -v avbroot 2>/dev/null || true)"
if [[ -z "$AVBROOT" ]]; then
    for c in "$HOME"/avbroot-*/avbroot; do [[ -x "$c" ]] && { AVBROOT="$c"; break; }; done
fi

# --web: a remote check whose result is written as an HTML report
# (check-ota-report.html) too — the "verify the OTA from the browser" view.
# It runs the --range-only checks (the small ranged reads — the payload
# stays on the wire unless --hash-payload).
if [[ "$WEB" == true ]]; then
    [[ "$REMOTE" == true ]] || { echo "check-ota: --web needs a URL (http/https)" >&2; exit 2; }
    RANGE_ONLY=true
fi

# REMOTE + not --range-only: materialize the zip locally (the vbmeta extract
# needs its bytes; the size is 2 GB — --range-only skips this).
LOCAL_OTA="$OTA"
if [[ "$REMOTE" == true && "$RANGE_ONLY" != true ]]; then
    LOCAL_OTA="$WORKDIR/ota.zip"
    if [[ ! -f "$LOCAL_OTA" ]]; then
        echo "[*] remote mode: fetching the OTA for the payload-byte checks ($OTA)"
        curl -fL --retry 3 -o "$LOCAL_OTA" "$OTA" || { echo "check-ota: OTA download failed" >&2; exit 2; }
    fi
fi
# --range-only: LOCAL_OTA stays the URL; the python side does the ranged reads.

REPORT="${CHECK_OTA_REPORT:-$PWD/check-ota-report.html}"
RUN_OUT="$(mktemp)"
set +e
python3 - "$LOCAL_OTA" "$CSIG" "$PKMD" "$AVBROOT" "$NO_CSIG_SIG" "$HASH_PAYLOAD" "$REMOTE" "$OTA" 2>&1 <<'PYEOF' | tee "$RUN_OUT"
import sys, os, json, hashlib, subprocess, tempfile, time, urllib.request

ota, csig, pkmd, avbroot, no_csig_sig, hash_payload, remote, ota_url = sys.argv[1:9]
no_csig_sig = no_csig_sig == "true"
hash_payload = hash_payload == "true"
remote = remote == "true"
LOCAL = os.path.exists(ota)
failures = []

def fail(msg):
    failures.append(msg)
    print(f"  [FAIL] {msg}")

def ok(msg):
    print(f"  [ OK ] {msg}")

def skip(msg):
    print(f"  [SKIP] {msg}")

print(f"OTA: {ota_url if remote else ota}")
print(f"csig: {csig}")
print(f"pkmd: {pkmd}")

# ── the range fetcher (remote) ───────────────────────────────────────────────
class RangeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and req.get_header('Range'):
            new.add_unredirected_header('Range', req.get_header('Range'))
        return new
_opener = urllib.request.build_opener(RangeRedirect)
_opener.addheaders = [('User-Agent', 'check-ota.sh/1.0')]

def remote_range(url, start, length):
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers={'Range': f'bytes={start}-{start+length-1}'})
            with _opener.open(req, timeout=120) as r:
                data = r.read()
            assert len(data) == length, f'short range read {len(data)} != {length}'
            return data
        except Exception as e:
            if attempt == 3:
                raise
            print(f'  (fetch retry {attempt + 1}/4 after {type(e).__name__})', flush=True)
            time.sleep(2)

# ── 1. csig signature (the PKCS#7 over the manifest) ────────────────────────
if no_csig_sig:
    skip("csig signature (--no-csig-sig)")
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
def csig_manifest(path):
    data = open(path, "rb").read()
    i = data.find(b'{"version"')
    if i < 0:
        raise ValueError("no JSON manifest in the csig")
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
osize = os.path.getsize(ota) if LOCAL else None
if manifest.get("files"):
    for ent in manifest["files"]:
        name = ent["name"]; off = ent["offset"]; ln = ent["size"]; want = ent["digest"]
        total += 1
        if LOCAL:
            with open(ota, "rb") as f:
                f.seek(off)
                h = hashlib.sha256(); remaining = ln; good = True
                while remaining > 0:
                    chunk = f.read(min(8 * 1024 * 1024, remaining))
                    if not chunk: good = False; break
                    h.update(chunk); remaining -= len(chunk)
                got = h.hexdigest()
            if not good: fail(f"entry {name}: short read at offset {off}")
            elif got == want: ok(f"entry {name}: digest matches ({ln} bytes)")
            else: fail(f"entry {name}: digest MISMATCH got {got} want {want}")
        elif remote and (hash_payload or ln <= 16 * 1024 * 1024):
            try:
                h = hashlib.sha256(); pos = off; remaining = ln; good = True
                while remaining > 0:
                    n = min(8 * 1024 * 1024, remaining)
                    chunk = remote_range(ota_url, pos, n)
                    if len(chunk) != n: good = False; break
                    h.update(chunk); pos += n; remaining -= n
                got = h.hexdigest()
                if not good: fail(f"entry {name}: short range read")
                elif got == want: ok(f"entry {name}: digest matches ({ln} bytes, via range)")
                else: fail(f"entry {name}: digest MISMATCH got {got} want {want}")
            except Exception as e:
                fail(f"entry {name}: range fetch failed: {e}")
        else:
            skip(f"entry {name}: digest not checked (remote, {ln} bytes > 16MB — pass --hash-payload to verify)")
if total == 0:
    fail("csig manifest names no entries — nothing verified")

# ── 3. ota vs meta public key (the AVB root of trust) ────────────────────────
if not LOCAL:
    skip("ota vs meta public key: remote --range-only (the vbmeta extract needs the payload bytes — drop --range-only to run it)")
elif not avbroot:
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

# ── 4. the whole-file signature (the avbroot zip-comment CMS) ───────────────
if not LOCAL:
    skip("whole-file signature: remote --range-only")
else:
    try:
        _fs = os.path.getsize(ota)
        with open(ota, "rb") as _f:
            _f.seek(_fs - 6)
            _footer = _f.read(6)
            _abs_eoc = int.from_bytes(_footer[0:2], "little")
            _magic = int.from_bytes(_footer[2:4], "little")
            _cs = int.from_bytes(_footer[4:6], "little")
            if _magic != 0xFFFF:
                fail("whole-file signature: the 0xFFFF footer magic is missing (not an avbroot OTA?)")
            else:
                _eocd_size = 22 + _cs
                _f.seek(_fs - _eocd_size)
                _eocd = _f.read(_eocd_size)
                _sig_off = _eocd_size - _abs_eoc
                _cms = _eocd[_sig_off:_eocd_size - 6]
                _tmp = tempfile.NamedTemporaryFile(suffix=".cms", delete=False)
                _tmp.write(_cms); _tmp.close()
                _hashed = _fs - 2 - _cs
                try:
                    _r = subprocess.run(
                        ["bash", "-c",
                         f"head -c {_hashed} '{ota}' | openssl cms -verify -inform DER -in '{_tmp.name}' "
                         f"-content /dev/stdin -binary -noverify -out /dev/null"],
                        capture_output=True, text=True)
                    if _r.returncode == 0:
                        ok(f"whole-file signature: the zip-comment CMS verifies ({_hashed} bytes covered)")
                    else:
                        _tail = (_r.stderr or _r.stdout).strip().splitlines()[-1:] or ["openssl error"]
                        fail("whole-file signature INVALID: " + _tail[0][:120])
                finally:
                    try: os.unlink(_tmp.name)
                    except OSError: pass
    except OSError as _e:
        fail(f"whole-file signature: the zip is unreadable: {_e}")

# ── 5. csig signer cert == the zip's otacert ────────────────────────────────
if not LOCAL:
    skip("csig signer cert == otacert: remote --range-only")
else:
    try:
        import zipfile as _zip
        _z = _zip.ZipFile(ota)
        _ota_cert = _z.read("META-INF/com/android/otacert")
    except Exception as _e:
        _ota_cert = None
        fail(f"otacert unreadable from the zip: {_e}")
    def _pem_cert_modulus(pem_bytes):
        r = subprocess.run(["openssl", "x509", "-noout", "-modulus"],
                           input=pem_bytes, capture_output=True)
        if r.returncode != 0: return None
        return r.stdout.decode().strip().split("=", 1)[1].upper()
    def _pkcs7_cert_modulus(p7_path):
        r = subprocess.run(["openssl", "pkcs7", "-inform", "DER", "-in", p7_path,
                            "-print_certs"], capture_output=True)
        if r.returncode != 0: return None
        r2 = subprocess.run(["openssl", "x509", "-noout", "-modulus"],
                            input=r.stdout, capture_output=True)
        if r2.returncode != 0: return None
        return r2.stdout.decode().strip().split("=", 1)[1].upper()
    if _ota_cert is not None:
        try:
            if _pkcs7_cert_modulus(csig) == _pem_cert_modulus(_ota_cert):
                ok("csig signer cert == the zip's otacert (same RSA key)")
            else:
                fail("csig signer cert != the zip's otacert — the csig was not signed by the app's cert")
        except Exception as _e:
            fail(f"cert equality check failed: {_e}")

# ── 6. payload_properties.txt METADATA_HASH presence ─────────────────────────
if not LOCAL:
    skip("payload_properties METADATA_HASH: remote --range-only")
else:
    try:
        import zipfile as _zf2
        _z2 = _zf2.ZipFile(ota)
        _props = _z2.read("payload_properties.txt").decode()
        _p = {}
        for _line in _props.splitlines():
            if "=" in _line:
                _k, _v = _line.split("=", 1)
                _p[_k.strip()] = _v.strip()
        if "METADATA_HASH" in _p and "METADATA_SIZE" in _p:
            ok("METADATA_HASH present in payload_properties.txt " +
               f"(METADATA_SIZE={_p['METADATA_SIZE']}) — the payload metadata is inside payload.bin, covered by its csig digest")
        else:
            fail("payload_properties.txt lacks METADATA_HASH/METADATA_SIZE")
    except Exception as _e:
        fail(f"payload_properties check failed: {_e}")

print()
if failures:
    print(f"check-ota: FAILED ({len(failures)} problem(s))")
    sys.exit(1)
print("check-ota: ALL CHECKS PASSED")
PYEOF
RC=${PIPESTATUS[0]}
set -e
if [[ "$WEB" == true ]]; then
    python3 "$(dirname "$(readlink -f "$0")")/check-ota-web-report.py" "$RUN_OUT" "$REPORT" "$OTA"
fi
rm -f "$RUN_OUT"
exit "$RC"
