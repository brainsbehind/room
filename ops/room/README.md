# The room's image (step 5 «Запечатана кімната»)

The room is the product's server in an Azure confidential VM (AMD SEV-SNP, a vTPM). Key Vault releases the room's key
(an exportable RSA-HSM key with a release policy) only to a VM whose attested PCR 4 is the one of an image built here.
The design notes and what was measured on Azure are in our private notes; this file says what the code does and why.
Moving production into a room is not done here: it needs the owner's word and a short announced stop.

## What boots, and what is measured

The firmware (Secure Boot off) loads `\EFI\BOOT\BOOTX64.EFI` from the image's ESP: one UKI, our patched systemd stub
with the kernel, its cmdline and an initrd of one static `/init`. PCR 4 gets the Authenticode hash of the UKI, then of
the kernel the stub loads, so it names all of these (`pcr4.py`). The cmdline names the root: a squashfs under dm-verity,
its root hash, salt and size in `bbroom.verity=`. So the root is measured too, without the firmware reading it.

| | |
|---|---|
| `stub/bbroom-stub.patch` | the stub never takes a cmdline from the boot entry (with Secure Boot off the stock one does, and measures it only into PCR 12, which the token does not carry), never reads the SMBIOS cmdline extra, and loads no add-on from the ESP (one built as a boot-services driver would be measured into PCR 2, which the policy does not name). Credentials and sysexts it still packs from the ESP land under `/.extra` of the initramfs, which `/init` never reads and which is gone from sight after it switches to the root |
| `init/init.c` | `/init`: three modules (dm-bufio, dm-verity, overlay), then none (`modules_disabled`), no kexec; refuses to boot if the EFI variable `SystemdOptions` is there; maps the root by its partition name with `restart_on_corruption`; `/var` an overlay in memory, `/run` and `/tmp` tmpfs, `/etc` and `/usr` read only; then systemd |
| `image.py` | the cmdline (`lockdown=integrity`, `module.sig_enforce=1`, no credentials from SMBIOS), the GPT disk, the fixed VHD footer, the manifest |
| `packages.txt` | the root: Ubuntu's Essential set and these; no apt, no sshd, no walinuxagent or extension, no cloud-init |
| `rootfs/` | the launcher and its unit, the state mount, the network, sysctl, a volatile journal |
| `rootfs-debug/` | the debug variant only: a root shell on the serial console |
| `inside.sh` | masks every getty (ttyS0 too), the debug shell, emergency and rescue, every systemd generator (they read options from the cmdline and, with Secure Boot off, from an EFI variable), systemd's TPM setup, logind and the timers |
| `pins.env` | the snapshot of Ubuntu, the kernel, systemd's source, Node, Microsoft's attestation client, SOURCE_DATE_EPOCH |

The launcher (`rootfs/usr/lib/bbroom/launch`, `bbroom-launch.service`): attests to our attestation provider, asks the
vault to release the room's key, opens it in the vTPM (PolicyPCR on PCR 0–7), checks it is the key the vault named,
and hands it to the next program as one frame through descriptor 3 (`DESK_ROOM_KEY_FD`; `lib/datakeys.js`
`roomKeyFromFd`), as the room's user, never on a disk or in an argument; no other descriptor than the console's goes
on with it (whatever the attestation client left open is closed first). The vault's «no» to this image ends it (exit 3,
no restart), and so does a next program that does not start once it has the key (exit 4). In this stage the next program is `check/room-open.js`, which opens every project's data key on the state
disk and says what opened; when the room runs the product it is the supervisor, `runner/serve.js` (below).

The product itself (`server.js`) knows it is in the room by the launcher's pipe (`DESK_ROOM_KEY_FD`), the runner's
release (`BBROOM_RELEASE`) or a room master named (`DESK_DATA_MASTER=skr:…`). There it starts only with the room's key
open and `DESK_DATA_SEAL`, `DESK_DB_SEAL`, `DESK_LISTS_SEAL` and `DESK_JOURNALS_SEAL` all `on`: a key that did not come
(no pipe, a broken or cut frame, an unreadable or another `DESK_ROOM_PUBLIC`), a key of another version, another master
or a seal off stops it with exit 3, before it writes anything (`lib/datakeys.js` `roomStart`), so the room never writes
new data plain. Outside the room nothing of this applies.

The room opens only a copy of a data key that bears its mark: an HMAC over the copy and its project under a key derived
from the released key, so only a process that holds that key makes or checks one (`lib/datakeys.js`, the room's mark).
A copy the room makes bears it at once. A copy added outside (`tools/datakeys.js rewrap --to skr:…`, a tool of the
product, with the public half alone) bears none, as one planted by anybody who can write the project's key file would bear none: the room does not
open it by itself, so it never seals with a key somebody else chose. It takes such a copy once, in a release made for
the move: its `room.json` names the vault's master in `DESK_DATA_CONFIRM` (`kv:<vault>/<key>`, nothing else), and the
room marks the copy only when the vault's copy in the same file opens into the very same key (`tools/datakeys.js take
--confirm kv:…` does the same). That guards the move window only: a vault copy is made with the vault key's public half
too, so somebody who can write the file could plant both copies of a key of their own and have it taken while that
release runs and the room's identity may still unwrap with the vault key. So after the move the next release names
no `DESK_DATA_CONFIRM`, the vault's copies go (`drop --kind kv`, in the room) and the room's identity loses the vault
key's unwrap right; from then on nothing unmarked is taken at all. `room.json` is in the image, so a release that takes
is a PCR 4 of its own, attested like any other. `check/room-open.js` opens the copies without the mark too, read only
(no key made, nothing sealed or written), and says per project whether the mark is on. A new version of the room's key
takes its copies the same way, confirmed by the old version's marked copy: both keys in one process, a later change of
the launcher (it hands over one key now).

«Яка програма працює з вашими даними» (`lib/roomreport.js`): the product answers `GET /api/room/attestation` (JSON) and
`GET /room` (a page, Ukrainian or English, no script; also by its first address `/api/room`) to anybody. In the room they give what the room holds, as it
holds it: the release the runner checked and runs (`BBROOM_RELEASE`, and `BBROOM_RELEASE_DIR`, its folder: the
statement, the release key's signature and the log's entry), the image's manifest the release carries (its `image/`:
the manifest, its signature and the log's entry, decision 42) and the attestation report. The launcher asks for that
report once the key is released: one more attestation with a nonce of its own (`bbroom-report-…`), never the token the
vault was asked with, written to `/run/bbroom-report/report.jwt` (0444, a folder of its own: init's `/run/bbroom` stays 0700) and named by `BBROOM_ATTESTATION`. It is given 60 seconds: without a
report the room goes on and the page says it holds none. The release's signature and log entry are shown only when the
entry is the log's record of that very statement with that very signature (as the runner checked them); the image's
manifest only when its entry is, and beside it whether its PCR 4 is the report's (two values compared). Nothing is
verified there for the reader, and the page says how to check each part. Outside the room both say that the product does not run in a sealed room yet, and nothing of a room.

## Build

On a throwaway Ubuntu 24.04 machine (never the room, never production), as root:

    sudo ops/room/build.sh --config ops/room/config/<name>.json --variant prod <out>
    sudo ops/room/build.sh --config … --variant debug <out-debug>

It makes a builder root from the pinned snapshot and does everything inside it. Out: `bbroom-<variant>.efi` (the UKI),
`bbroom-<variant>.vhd`, `manifest-<variant>.json` (PCR 4 in hex and base64, every input's hash), `SHA256SUMS-<variant>`
and the package list. Two builds of the same tree give the same bytes, on one machine or on two: build again with
another `--work`, or elsewhere, and compare `SHA256SUMS`. Checked 15.12.2026: the private tree on our build machine (8
CPUs) and the public copy of the same commit on Azure's test build machine (4 CPUs, another name and search domain) gave
the same UKI, VHD, manifest and package list; so did a build with the resolver changed. Before that fix the root kept
the build machine's resolv.conf, and the two machines' PCR 4 differed. Whoever builds: both scripts set `umask 022`, our
files go in as 0755 and 0644 whatever modes the checkout has, and a folder the root has already keeps the modes its
packages gave it. The config names the attestation provider, the vault, the key and its version, the room's user and the
next program; it is in the image, so a change of it is a new PCR 4. `config/spike.json` is the test room's on Azure
(made-up data; its resources go after 24.12.2026).

`--rootfs <dir>` makes the image of a root made before (to check a changed root). The root says what it was made as
(`usr/lib/bbroom/room.json`), and `image.py root-check` stops the build unless that is this variant with this config,
and a prod root has none of `rootfs-debug/`'s files: a debug root never comes out labelled prod, which is all
`policy.py` goes by.

## The policy, and a new image

    python3 ops/room/policy.py --authority https://<provider>.<region>.attest.azure.net <out>/manifest-prod.json > policy.json
    az keyvault key set-attributes --vault-name <vault> --name <key> --policy policy.json

(on the versionless key: the vault refuses a policy on a version). `policy.py` refuses a debug manifest. A new image:
both manifests first, the machines move to the new one, then the new one alone. Only the key's owner sets the policy.

The attestation provider's own policy (type AzureGuest) is `attestation-policy.txt`, as set on the spike's provider:
it only denies, on five of Azure's claims about the VM, and adds two claims of ours (`bb-secureboot`, `bb-policy`).
The claims the release policy names (`x-ms-attestation-type`, `x-ms-isolation-tee.x-ms-compliance-status`,
`x-ms-azurevm-attested-pcr-values.pcr4`) are Azure's own: the provider's policy does not issue them.

## Check on Azure

1. Upload the VHD as a page blob and make a Compute Gallery image version of it (the definition: Linux, Specialized,
   V2, `SecurityType=ConfidentialVmSupported`).
2. A state disk of made-up projects, owned by the room's user (the launcher hands over as `bb`, and the files are 600):

       node ops/room/check/test-state.js st skr:<vault>/<key>/<version> <public half: PEM, or the vault's JSON> 2
       uid=$(awk -F: '$1=="bb"{print $3}' <work>/w/rootfs-prod/etc/passwd)     # 992 in this build
       sudo chown -R $uid:$uid st && sudo chmod -R go-rwx st
       truncate -s 64M state.ext4 && sudo mkfs.ext4 -q -L bbroom-state -d st state.ext4
       SOURCE_DATE_EPOCH=… python3 ops/room/image.py data-disk bbroom-state=state.ext4 --out state.vhd --seed <64 hex>

   uploaded as a page blob and made a managed disk (`az disk create --source <blob>`), one per test VM.
3. A VM from it: `--security-type ConfidentialVM --os-disk-security-encryption-type VMGuestStateOnly
   --enable-secure-boot false --enable-vtpm true --specialized`, the user identity that may release the key, the state
   disk, boot diagnostics, a network group that lets nothing in. (`az vm create` asks for an SSH key even for a
   specialized image; it is not put into the VM: `osProfile` stays empty.)
4. The serial log (`az vm boot-diagnostics get-boot-log-uris`, then the blob): `bbroom-launch: attested pcr4=…` must
   be the manifest's, then `released`, `unwrapped in the vTPM`, and `bbroom-open:` with every key opened. The debug
   image and a changed image say `REFUSED`; a changed root under a good UKI does not boot (dm-verity).

## A release: made, signed, put in the public log (`release.js`)

The runner takes a release only when the release key signed it and the log holds it (`runner/runner.js`). `release.js`
makes those four files, and puts every prod image's manifest into the same log (decision 42):

    node ops/room/release.js release --git <repo> --commit <commit> --out <new dir> --trust trust.json \
        --key https://<vault>.vault.azure.net/keys/<name>/<version> --rekor https://rekor.sigstore.dev [--dry-run]
    node ops/room/release.js image --manifest <out>/manifest-prod.json --out <new dir> --trust trust.json \
        --key … --rekor https://rekor.sigstore.dev [--dry-run]
    node ops/room/release.js check --out <dir> --trust trust.json [--last <file>]

`release` is `make` (`git archive` of the commit and the canonical `release.json`), `sign`, `log` and `check`, each
also a command of its own. `--image <dir>` (a folder `image` made, checked first) puts the room's image into the
release's `image/`, for the room's page. The runner takes no release whose `image/` does not hold (signed by the
release key and in the log, as the release itself); whatever brings releases into the room brings the whole folder. The release key signs in Key Vault and never leaves it: `ES256` over the statement's SHA-256,
with the token of the machine's identity, or of `--token-file` (600, never printed). `file:<pem>` (600) is for a
staging room and the tests. A key that is not the one `trust.json` names signs nothing, and nothing the runner would
refuse is signed or sent (anybody may put a signature of ours into the public log). What goes to Rekor is a `hashedrekord`: the SHA-256, the signature and the release key's public half;
not the statement, the archive or the manifest. It is public and stays, so `--dry-run` prints it and sends nothing.
The log's answer is checked as the runner checks it before `entry.json` is written. Rekor v1 answers 5xx now and then:
asked again 6 times; an entry it holds already comes back by its `Location` (409). Exit 0, 2 (refused), 3 (bad use).

`trust.json` for the image: `release.js trust --repo brainsbehind/workspace --release-key <pem> --log-key <pem>
--log-name rekor.sigstore.dev`. The release key's public half comes from the vault; Rekor's key from
`https://rekor.sigstore.dev/api/v1/log/publicKey`. The log's id it prints must be Sigstore's own:
`c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d`. Checked on 14.12.2026, read only, nothing sent:
the key gives that id, and today's entries hold under it with trust by name (the current shard
`rekor.sigstore.dev - 4550998590437189948`, entry 4399272466 of 13:49 UTC) as do older ones (760000000, 11.12.2025).

The release key (proposed, made by the subscription's owner when production moves): EC-HSM P-256, not exportable,
operations `sign` and `verify` only, in a premium vault. The identity of the machine that releases after the tests
gets «Key Vault Crypto User» on that key alone. Until the move nothing calls `release.js`: no
release goes to the public log before a room runs it.

## The room runs the product: the supervisor (`runner/serve.js`)

The launcher hands the room's key over once a boot; the product is released several times a day. So the next program of
a room that runs the product is the supervisor, which the image holds with the runner (`inside.sh` puts `runner/` into
`/usr/lib/bbroom/runner/`, and `trust.json` when the config names one in `trust`):

    "next": ["/opt/node/bin/node", "/usr/lib/bbroom/runner/serve.js",
             "--source", "https://<account>.blob.core.windows.net/<container>", "--trust", "/usr/lib/bbroom/trust.json",
             "--keep", "/srv/bb/state/room", "--runs", "/tmp/bbroom-runs"]

(`--keep` on the state disk beside the product's home, never inside it: at the move `DESK_HOME` is
`/srv/bb/state/prod`, as on today's production server. `--runs` in memory and writable by the room's user: `/tmp` is a tmpfs. Both
must be folders the room's user may write, or the supervisor ends with exit 3: in this stage `srv-bb-state.mount` mounts
the state disk read only, and the move's image mounts it writable.)

It reads the launcher's frame from descriptor 3 once and keeps it for as long as it runs, never looking inside it; each
start of the product gets a pipe of its own with that frame (`DESK_ROOM_KEY_FD=3`, as from the launcher), so the product
takes the key the same way at every start. It starts the release it ran before (kept on the state disk, checked again as
the runner checks it) and looks at the source every minute. A newer release is fetched into the state disk, checked
whole (`runner.js verifyRelease`: the release key's signature, the public log's entry, the archive, its image, not
older than the release run before), and only then is the product stopped (SIGTERM, killed after `--stop` seconds) and
the new release started from a new folder. It becomes the room's release once it answers `/api/health` (on `PORT`):
`current` names it first, then `last.json` records it (each written under a new name, flushed to the disk and renamed
over the old, so a power cut leaves the record whole). A release that does not answer in `--ready` seconds is stopped,
written into `refused.json` and never tried again; the one before starts again. A product that ends by itself starts
again after a pause that grows from `--pause` to five minutes. The source is not trusted: it can hold a release back (or
a release's image: the room page then shows no manifest, never another's),
never make the room run one that does not hold or an older one; a release of it that does not hold is not fetched again
for an hour, and after a fetch cut short, a release fetched that does not hold or one the state disk did not take, the
next fetch waits a pause that doubles from `--every` up to an hour (a release kept starts it again from `--every`). Exit 3 (the unit does not start it again): an option, the trust, a `--keep` or `--runs` it may not write, a
`last.json` that is not a record of a release, a frame that did not come whole. At a start the record catches up with
the kept release (a stop between naming it and recording it), so a release made between the two is never taken. Nothing else ends it: a release that does not hold, a product that fails, a
source that does not answer, a state disk that does not take a write (said once; a record is tried again at each look,
and the room's release runs on). Whatever ends it, the product stops first.

The source is a folder of each release and `latest`, the name of the newest, written after the folder is whole:

    node ops/room/release.js put --out <release dir> --trust trust.json --to https://<account>.blob.core.windows.net/<container>

`put` takes only a release that holds, and writes a release's files only where there are none (`If-None-Match: *`),
`release.json` last, so a name that holds it is whole. Put again, the name must hold the same files, no more and no
fewer: after a put cut short the rest are written; the same release signed again, or put with an image and then
without (or the other way round), is refused, in a folder or a container, and `latest` stays. A blob container is written with the machine's identity (Storage Blob Data
Contributor on that container, for the machine that releases after the tests) and read with the room's (Storage Blob
Data Reader on it: the product's code is not public, decision 48). A folder (`--to /path`) is for a staging room and the
tests. Nothing writes to a container before the move.

## Decisions of 12.12.2026

The questions of this step in our decision log (items 38–43), decided on 12.12.2026, and what each asks of the move
of production into the room:

- **38. The vault's copies of the data keys stay.** After the move each project's data key keeps its copy under the
  vault's key beside the room's (`lib/datakeys.js`): without it an outage of Azure's attestation or a broken image would
  lose every project's data. Opening it is the subscription owner's alone, and every unwrap is in the vault's AuditEvent
  log (decision 34); the page of access says so.
- **39. The production room key's release policy is made immutable**, and the owner roles are taken off that key,
  before production moves. A new image then means a new key whose policy names it, and every project's data key
  rewrapped to it (`rewrap`, `lib/datakeys.js`) while the old room still runs, or from the vault's copy: «both manifests
  first» above holds only for a key whose policy can still change (the spike's).
- **40. The public Rekor**, not a log of ours: the production `trust.json` of the runner names it (`rekor.sigstore.dev`,
  by `name`). The runner checks an entry without the network (the inclusion proof and the signed checkpoint come with
  the release), so a Rekor that is down holds back only a new release. Rekor v2 (other keys, another shape of entry):
  the runner learns it before v1 is turned off.
- **41. `/room`**: the page by an address of its own (`location = /room` in `ops/nginx-tenant.conf`; the product
  answers `/room` and `/api/room`). The nginx files go in before the release that links it (`sudo ops/install-nginx.sh`).
- **42. Every image's manifest is published** (`manifest-prod.json`: its PCR 4 and every input's hash) with the release
  in the public log and on the room's page, so anybody can hold PCR 4 against what the image was made of.
- **43. A fresh report for each visitor, after the move**: a small helper in the room asks the vTPM for a report with
  the visitor's own nonce, a few a minute at most. The product itself gets no access to the vTPM (the room's key is
  unwrapped there); until the helper, the report of the start stands.

## The public copy (decision 48)

The room's code is public in a repository of its own, https://github.com/brainsbehind/room, so that anybody can
rebuild the image, hold its PCR 4 against the room's report and read what handles the room's key; the product's code
stays private (a release is checked by its signature and its entry in the public log, not by reading it).
`public/export.sh <commit> <out-dir>` makes the copy from a commit of this repository: `ops/room` (but `public/`),
`lib/datakeys.js` (the image carries it), `lib/roomreport.js`, the room's tests that need nothing of the product and
their two helpers; at the top `public/`'s README.md, LICENSE (Apache 2.0) and NOTICE, and `SOURCE`, the commit it came
from. Every file is the commit's, byte for byte: the public copy builds the image the private tree builds
(`test/room-public.test.js`). So whatever goes into one of these files is public: no names of our machines, vaults or
people in their comments and tests. A room's config names that room's attestation provider, vault and key (the test
room's `config/spike.json`, throwaway; the production one is published with its manifest anyway, decision 42). A room
test that needs the product (`server.js`) stays out of the list.

To publish a commit: export it into a new folder, `rsync -a --delete --exclude=.git <out>/ <clone of the public
repository>/`, one commit there whose message names the source commit, push. Each image published (decision 42) names
the source commit in its manifest, and the public repository holds a copy of it.

## Known

- Azure makes the OS disk at least 1 GiB, so the kernel says the backup GPT header is not at the end of the disk: the
  partitions are read from the first one; a warning only.
- `login` (Essential) stays in the root; nothing runs it.
- The kernel must have built in what the room needs after `/init` (squashfs, ext4, efivarfs, Hyper-V storage and
  network, the TPM): `inside.sh` checks its config on every build and stops if one is a module.
- `bbroom-launch.service` is not started again after exit 3 (the vault said no, or no room key), 2 (keys that do not
  open) or 4 (the next program did not start): trying again would only have the key released again.
- **Not checked yet: the host's AMD firmware.** AMD-SB-3059 (CVE-2026-0462, «Mior», 10.11.2026): a hypervisor of a
  host whose SEV firmware is older than the fix (EPYC 7003, which Azure's DCasv5/ECasv5 run on: SEV FW 1.3A.03,
  TCB[SNP] 0x1F) can run another image under the measurement of ours. Only the host's firmware fixes it. The
  attestation policy here sees no TCB claims (measured on the test room), and the key's release policy compares only
  for equality, so neither refuses an unpatched host now. Before production moves: read the TCB claims of the token on
  a test room, have the release policy name the fixed values only, or have Azure confirm its hosts are fixed, and say
  which on `/room`.
