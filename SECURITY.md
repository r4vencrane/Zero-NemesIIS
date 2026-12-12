# Security policy

## Scope

This repository ships an offensive security tool. The policy below covers
**defects in the tool itself**, not the vulnerability it detects.

In scope:

- A crash or traceback caused by malformed input.
- A case where the tool reports `VULNERABLE` without the marker or the nonce
  being present (false positive).
- A case where a patched host is reported `NOT_VULNERABLE` for the wrong reason,
  hiding a real gap.
- Unintended side effects on a target: more requests than `--profile` implies,
  writes, state changes.
- Credential or target data leaking into logs or CSV in plain text.

Out of scope:

- "This tool can be used to attack people." Yes. That is what it is for, and it
  requires authorisation.
- Reports that a specific unpatched host is vulnerable. Patch it.

## Reporting

Open a private security advisory on this repository, or email the maintainer.
Please include the command line, the input that triggered it, and the observed
versus expected output. Do not include client hostnames, IPs or captured
response bodies; redact them.

Expect an acknowledgement within a few days. This is a volunteer project with
no bounty programme.

## Safe use

Run it only against assets you own or have written permission to test. Prefer
`--dry-run` first, then `--safe`, then scale up. Keep the CSV output out of
version control — it is a list of your unpatched hosts.
