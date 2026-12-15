# Brains Behind: the sealed room

[Brains Behind](https://brainsbehind.io) is a workspace for sales teams with an AI agent in it. Its server opens
customers' data: their conversations, their people, their notes. The sealed room is the machine that is to run that
server: an Azure confidential VM (AMD SEV-SNP, a virtual TPM) whose memory the cloud and its admins cannot read, booting
an image nobody can log into, which gets the key to customers' data only after it has proven which image it runs.

This repository is the room's code, so that anybody, not only an auditor of ours, can check what runs with the data:
rebuild the image, compare it with what the room attests, and read the programs that touch the key. The product's own
code is private. The room does not let a release of it run unseen: it runs only a release signed by our release key
and written into Sigstore's public log, Rekor.

**Status (December 2026).** The image, its launcher and the key's release policy were checked on Azure with made-up
data: the key was released to the image built here and refused to a changed one. The runner and the supervisor are
held by the tests here. Production does not run in a room yet. Until it does, https://brainsbehind.io/room says so;
once it does, that page shows the room's attestation report, the image's manifest and the release it runs.

## What is here

Every file below is, byte for byte, the file at the same path in our private repository at the commit named in
`SOURCE`. Each commit of this repository is one such copy; its message names that commit.

| | |
|---|---|
| `ops/room/` | the room: the reproducible image (`build.sh`, `inside.sh`, `image.py`, `pcr4.py`, `init/`, `stub/`, `rootfs/`, `pins.env`), the launcher (`rootfs/usr/lib/bbroom/launch`), the key's release policy (`policy.py`), the runner and the supervisor that check and run the product's releases (`runner/`), the tool that makes, signs and logs a release (`release.js`). **`ops/room/README.md` describes all of it in detail** |
| `lib/datakeys.js` | the product's data keys: how a project's key is opened with the room's key, and how the room reads the key the launcher hands over. The image carries this file |
| `lib/roomreport.js` | what the product shows at `/room` and `/api/room/attestation` |
| `test/` | the room's tests: `node --test test/*.test.js` (Node 22 and `python3`; the launcher's tests skip without python's `cryptography`, `/init`'s without a C compiler) |

## How to check the room

1. **The image.** On a throwaway Ubuntu 24.04 machine, as root, build the image from this repository with the room's
   config (its manifest names the config and the commit):

       sudo BBROOM_COMMIT=<the commit in SOURCE> ops/room/build.sh --config ops/room/config/<name>.json --variant prod out

   Two builds of the same tree give the same bytes, on another machine too (checked on two). `out/manifest-prod.json`
   holds the image's PCR 4. The room's attestation report, signed by Microsoft Azure Attestation, holds the PCR 4 the
   machine booted with: they must be the same.
2. **The release.** The room runs only a release signed by our release key whose entry is in Rekor
   (`ops/room/runner/runner.js`). `/room` shows the release's statement, its signature and its log entry;
   `node ops/room/release.js check --out <the release's folder> --trust <trust.json>` checks them as the room does.
3. **The code.** Read the launcher, the runner, the supervisor and `lib/datakeys.js`: they are all that handle the
   room's key.

## Reporting a problem

Please report a vulnerability privately, through GitHub's «Report a vulnerability» on this repository, or by email to
hello@brainsbehind.io.

## License

Apache License 2.0 (`LICENSE`), with the exception named in `NOTICE`.
