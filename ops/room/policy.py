#!/usr/bin/env python3
"""The release policy of the room's key, from the manifests of the images it may be released to (ops/room, step 5
«Запечатана кімната»). One anyOf entry per image: our attestation provider as the authority, an Azure guest
attestation of a confidential VM Azure calls compliant, and that image's PCR 4. A debug image never goes in: this
refuses it, whatever else is asked.

usage: policy.py --authority https://<provider>.<region>.attest.azure.net <manifest.json> [<manifest.json> ...]

A new image: its entry is added beside the old one, the machines move to it, then the old entry goes (one call of
this with both manifests, then one with the new one alone). Only the owner sets the policy on the key.
"""
import base64
import json
import re
import sys

AUTHORITY = re.compile(r'^https://[a-z0-9]{3,24}\.[a-z0-9]+\.attest\.azure\.net$')


class PolicyError(Exception):
    pass


def entry(authority, manifest):
    if manifest.get('variant') != 'prod':
        raise PolicyError('%s is a %s image: only a prod image goes into the policy, never a debug one'
                          % (manifest.get('image', '?'), manifest.get('variant', 'unnamed')))
    b64 = manifest.get('pcr4_b64', '')
    try:
        raw = base64.b64decode(b64, validate=True)
    except Exception:
        raw = b''
    if len(raw) != 32 or base64.b64encode(raw).decode() != b64:
        raise PolicyError('%s has no PCR 4 (32 bytes, base64)' % manifest.get('image', '?'))
    if manifest.get('pcr4_hex', '').lower() != raw.hex():
        raise PolicyError('%s: its PCR 4 in hex and in base64 differ' % manifest.get('image', '?'))
    return {'authority': authority, 'allOf': [
        {'claim': 'x-ms-attestation-type', 'equals': 'azurevm'},
        {'claim': 'x-ms-isolation-tee.x-ms-compliance-status', 'equals': 'azure-compliant-cvm'},
        {'claim': 'x-ms-azurevm-attested-pcr-values.pcr4', 'equals': b64},
    ]}


def policy(authority, manifests):
    if not AUTHORITY.match(authority or ''):
        raise PolicyError('the authority is our attestation provider: https://<name>.<region>.attest.azure.net')
    if not manifests:
        raise PolicyError('name at least one image')
    entries = [entry(authority, m) for m in manifests]
    seen = set()
    out = []
    for e in entries:
        k = e['allOf'][2]['equals']
        if k not in seen:
            seen.add(k)
            out.append(e)
    return {'version': '1.0.0', 'anyOf': out}


def main(argv):
    if len(argv) < 3 or argv[0] != '--authority':
        sys.stderr.write(__doc__)
        return 2
    try:
        print(json.dumps(policy(argv[1], [json.load(open(f)) for f in argv[2:]]), indent=2))
    except (PolicyError, OSError, ValueError) as e:
        sys.stderr.write('policy.py: %s\n' % e)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
