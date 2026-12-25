rooted-graphene OTA
===

A fork of [rooted-graphene](https://github.com/schnatterer/rooted-graphene/).

See [Building a rooted Pixel phone](https://github.com/planetaltitude/dnswhitelist/blob/main/android/README.md#building-a-rooted-pixel-phone) to get started flashing on a new phone.

This repo executes the builds for the actual OTAs.

Outstanding issues: 
- Add key to Auditor to let Auditor verify builds.

You can find the OTA server URLs here:  
https://planetaltitude.github.io/ota/

## Verifying a release

`check-ota.sh` verifies a released OTA against its Custota `.csig` and the
repo's `avb_pkmd.bin` root of trust (csig signature, every manifest entry's
digest, the vbmeta chain, the whole-file signature, the csig-cert/otacert
equality):

    ./check-ota.sh <ota.zip URL-or-path>

Pass a URL for remote mode: the small entries are fetched with HTTP Range
requests and the zip is fetched into a temp dir for the payload-byte checks
(the full chain from a URL). `--range-only` keeps the payload on the wire
(~100 KB total; the payload-byte checks are skipped) — add `--hash-payload`
to verify the 2 GB payload too. `--web` (with a URL) writes the result as an
HTML page (`check-ota-report.html`).

To independently rebuild the release and compare its parts (everything
except the signatures), on a roomy machine with docker:

    ./rebuild-ota.sh --released <ota.zip> [--skip-build]
