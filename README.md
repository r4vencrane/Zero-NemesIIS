# nemesiis-scan

[![ci](https://github.com/r4vencrane/nemesiis-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/r4vencrane/nemesiis-scan/actions/workflows/ci.yml)

Inventory-scale verification tool for **CVE-2026-142748 ("NemesIIS")**, a
pre-authentication code injection in the ASP.NET runtime compilation pipeline
on .NET Framework, reachable through IIS.

By default it is a **triage and patch-verification tool**. It proves code
execution by writing a marker into the response body and setting one response
header, and that is all it sends. When you explicitly ask for it, `--exec` and
`--shell` reuse the same injection to run the command you typed through
`cmd.exe` or `powershell.exe` and hand you stdout. It never reads files on its
own, never drops a web shell and never persists anything.

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 [!] B I O H A Z A R D   C L A S S   I V                         RACCOON / 1998
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

       ███╗   ██╗ ███████╗ ███╗   ███╗ ███████╗ ███████╗ ██╗ ██╗ ███████╗
       ████╗  ██║ ██╔════╝ ████╗ ████║ ██╔════╝ ██╔════╝ ██║ ██║ ██╔════╝
       ██╔██╗ ██║ █████╗   ██╔████╔██║ █████╗   ███████╗ ██║ ██║ ███████╗
       ██║╚██╗██║ ██╔══╝   ██║╚██╔╝██║ ██╔══╝   ╚════██║ ██║ ██║ ╚════██║
       ██║ ╚████║ ███████╗ ██║ ╚═╝ ██║ ███████╗ ███████║ ██║ ██║ ███████║
       ╚═╝  ╚═══╝ ╚══════╝ ╚═╝     ╚═╝ ╚══════╝ ╚══════╝ ╚═╝ ╚═╝ ╚══════╝

▌ // CVE    : CVE-2026-142748
▌ // CLASS  : PRE-AUTH RCE  ·  IIS + ASP.NET
▌ // VECTOR : WinSxS traversal  →  #ExternalSource
▌ // GITHUB : github.com/r4vencrane

────────────────────────────────────────────────────────────────────────────────
                               S . T . A . R . S
────────────────────────────────────────────────────────────────────────────────
   built by r4vencrane  ·  v2.0
```

![zero_nemesiis banner](docs/banner.png)

## Status

| | |
|---|---|
| CVE | CVE-2026-142748 (CVSS 3.1 **9.8**, CWE-94) |
| Vendor advisory | Microsoft, released 2026-12-08 |
| Exploitation | Confirmed in the wild; added to the CISA KEV catalog on 2026-12-09 |
| Patch | Available since 2026-12-08 |

Because the patch is public and exploitation is already underway, the useful
question for defenders is no longer *"is this exploitable?"* but *"which of my
hosts are still unpatched?"* — and that is what this tool answers, one ordered
CSV row per asset.

## Why this exists

Most public NemesIIS PoCs are single-target: you point one at one URL and read
the console. That is fine for a demo and useless when you have 400 IIS servers
behind a change-management process.

`zero_nemesiis.py` takes a list of assets, checks them concurrently with a
bounded request rate, stops early on hosts that clearly are not IIS, prints one
line per asset, and writes an ordered CSV you can drop into a ticket or a
remediation tracker.

## What a hit looks like

A vulnerable host returns HTTP 200 with one of:

- the body marker `NEMESIIS-RCE:<machine name>`, or
- the response header `X-NemesIIS: <nonce>`

Both are checked. The machine name is written in two halves by the injected
code, so a server that merely echoes the request URL into an error page cannot
produce a false positive.

## Requirements

Python 3.8+ and nothing else. Standard library only, no `pip install`, no
scanner dependency, works from a jump host with no package manager.

## Usage

```bash
git clone https://github.com/r4vencrane/nemesiis-scan.git
cd nemesiis-scan
chmod +x zero_nemesiis.py
```

Quick triage of a list, with conservative defaults:

```bash
./zero_nemesiis.py -l assets.txt --safe --profile fast -o results.csv
```

Full sweep with a higher budget:

```bash
./zero_nemesiis.py -l assets.txt -T 20 --rate 15 --timeout 12 --retries 1 -o results.csv
```

Inspect what would be sent, without sending anything:

```bash
./zero_nemesiis.py -l assets.txt --dry-run
```

Assets can be `host`, `host:port`, `http://host` or `https://host:port`, one per
line; `#` and `//` start a comment, duplicates collapse, and `-l -` reads stdin.
CIDR ranges are rejected on purpose — expand them with your inventory first.

`-h` is not the stock argparse dump: it prints the same title card, then every
flag grouped by what you are doing (targets, execution, throttling, injection,
transport, output) with the examples and exit codes at the bottom.

![help panel](docs/help.png)

On a multi-asset run the table gets one live line at the bottom — a thin track
that fills, `n/total`, percentage and ETA — redrawn in place as each result
lands. It disables itself when stdout is not a terminal, under `--quiet`, with
`--no-color`, and for a single asset, so logs and pipelines stay clean.

![live progress bar](docs/progress.png)

### Common options

| Option | Purpose |
|---|---|
| `-l, --list FILE` | Asset file (`-` for stdin) |
| `-t, --target URL` | Single asset, repeatable |
| `-o, --csv FILE` | CSV path (default `nemesiis-results-<ts>.csv`) |
| `--no-csv` | Print only |
| `-T, --threads N` | Concurrent assets (default 10) |
| `--rate RPS` | Global request cap per second (default none) |
| `--timeout SEC` | Per-request deadline (default 12) |
| `--connect-timeout SEC` | TCP connect timeout |
| `--retries N` | Transport retries (default 1) |
| `--max-target-time SEC` | Time budget per asset (default 120, `0` disables) |
| `--max-body BYTES` | Response body cap per request |
| `--profile full\|fast` | Vehicle set: 55 components, or 17 proven ones |
| `--safe` | Preset: 4 threads, 4 req/s, 15 s timeout, 2 retries |
| `--proxy URL` | HTTP proxy via `CONNECT` |
| `--legacy-tls` | Start at TLS 1.0/1.1 (Server 2008 R2 / 2012) |
| `--verify-tls` | Enforce certificate validation (off: IIS labs are self-signed) |
| `--fingerprint` | On a miss, read the ASP.NET build from one extra request |
| `--no-preflight` | Skip the liveness request (saves one request per asset) |
| `-q` / `-v` | Hits only / extra detail |
| `--no-banner` | Plain one-line header for CI logs |
| `-y` | Skip the confirmation prompt |
| `--exec CMD` | Run one command on a single asset and print stdout |
| `--shell` | Interactive command loop on a single asset |
| `--interpreter cmd\|powershell` | Interpreter for `--exec` / `--shell` (default `cmd`) |
| `--log FILE` | Append the exec/shell transcript to a file |

## Output

Console, one line per listener under a `# asset:port` header:

```text
    # asset:port      verdict http  server        evidence                                                time
[1/3] 127.0.0.1:8121  VULN    200  IIS/10.0      NEMESIIS-RCE:LABWEB01                                   0.0s
[2/3] 127.0.0.1:8123  no-hit  400  IIS/10.0      400: bare IIS Bad Request, as the patched build answ…   0.0s
```

The summary repeats the ports that answered (`port 8121 x1`), so a host with
several IIS listeners is triaged per listener instead of per hostname.

CSV columns, ordered by the input index once the run finishes (rows are flushed
as they complete, so an interrupted run still leaves usable data):

```
idx, target, scheme, host, port, verdict, http_status, evidence, vector,
server, aspnet, requests, elapsed_s, detail, error, scanned_at
```

### Verdicts

| Verdict | Meaning |
|---|---|
| `VULNERABLE` | Marker or nonce header observed |
| `NOT_VULNERABLE` | IIS answered and the payload did not run |
| `INCONCLUSIVE` | The page compiled but the injected code did not run — check `defaultLanguage` / debug settings |
| `UNREACHABLE` | No HTTP answer at all |
| `SKIPPED` | Clearly not IIS (nginx, Apache, …) |
| `ERROR` | Local or transport error, see `error` |

## Running commands

`--exec` and `--shell` take exactly one asset — a list makes no sense when the
command targets one machine.

```bash
./zero_nemesiis.py -t https://iis.example.com --exec "whoami"
./zero_nemesiis.py -t iis.example.com:8080 --interpreter powershell --exec "Get-Process w3wp"
./zero_nemesiis.py -t iis.example.com::hostname        # inline form
./zero_nemesiis.py -t https://iis.example.com --shell --log session.txt
```

How it works: the command travels in a `?c=` query parameter on the same
crafted request. The injected `Shared Sub New` reads it, runs
`cmd.exe /c … 2>&1` or `powershell.exe -NoP -NonI -Command …`, and returns
stdout base64-encoded in the body marker (`NEMESIIS-RCE:<b64>`) and in the
`X-NemesiIS-Out` header. Each command recompiles the page with a fresh nonce, so
nothing is cached between commands; `--nonce` is therefore ignored in this mode.

Limits, both enforced before a packet is sent: the command itself
(`1200` chars) and the resulting request line (`3800` bytes, under the IIS
`maxUrl` default of 4096). Output is printed line by line and capped at 400
lines per command; the full text is always in the transcript when `--log` is
used. Exit status follows the command: `0` ran and printed, `1` ran with no
output (or the target is patched), `2` usage, `130` interrupted.

Treat this as remote administration on a box you were hired to test. It is the
same one-GET primitive as the scan, so it leaves the same trace: a WinSxS path
with `%E2%80%A8` and a `?c=` parameter.

## Exit codes

`0` no hit · `1` at least one `VULNERABLE` · `2` usage error · `130` interrupted

## Safety defaults

The tool is built to be boring to run against production:

- Global token-bucket rate limiter, shared by every worker.
- Hard per-asset time budget, so a black-holed host cannot stall the run.
- Early exits on `2×400`, `3×403`, `4×500-after-compile` and `2 empty answers`.
- `--dry-run` prints the exact requests without opening a socket.
- A confirmation prompt appears for multi-asset runs on a TTY.
- One request per component, cookie-less, no authentication, no mutation.
- In exec mode the only thing that changes on the target is what your command
  changes; the tool itself never writes to disk or to the registry.

## Detection (for defenders)

The request path contains a WinSxS directory plus URL-encoded U+2028
(`%E2%80%A8`) and typographic quotes (`%E2%80%9C` / `%E2%80%9D`), and it carries
a cookieless session token of the form `(X(A))`. In IIS W3C logs, start with:

```text
cs-uri-stem contains "/windows/winsxs/" AND
(cs-uri-stem contains "%e2%80%a8" OR cs-uri-stem contains "%e2%80%9c" OR cs-uri-stem contains "(x(a))")
```

Command execution adds a real signal: a `?c=` parameter on that same path, and
the `X-NemesiIS-Out` response header carrying base64 stdout. A host that only
scans never sends `c=`.

Also worth alerting on:

- Response header `X-NemesIIS` (this tool's channel, and a handy canary).
- `User-Agent: nemesiis-scan/1.0` — this tool. Published on purpose: defenders
  should be able to recognise authorised scans in their own logs.
- Outbound HTTP to `*.aspx` paths from servers that never make such requests.

These are starting points derived from the payload mechanics, not battle-tested
rules for every pipeline. Tune them against your own baseline before alerting.

## Affected and patch guidance

Affected: .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 and 4.8.1 on IIS
with ASP.NET enabled, including default installs and third-party applications
that use the runtime compilation pipeline. Apply the .NET Framework security
update from Microsoft's December 2026 release and restart. Exact build numbers
and KBs for your branch are in the MSRC advisory; do not trust a third-party
list over the vendor page.

Treat any Internet-facing IIS host that ran unpatched after 2026-12-08 as
potentially compromised — patching proves nothing about what already happened.

## Credits

The vulnerability was researched and named by Searchlight Cyber. Vendor advisory
by Microsoft. This tool is an independent field implementation focused on
fleet-scale verification; the request shape follows the published research.

Tool and banner by [r4vencrane](https://github.com/r4vencrane) —
`// GITHUB : github.com/r4vencrane` sits in the banner itself.

No author field on the tool: the research credit belongs to the people who found
and published the bug, and pretending otherwise would be sloppy. The scanner is
the work being claimed here, not the vulnerability.

If this repository helped you close out a KEV ticket, a star is appreciated and
costs you nothing.

## Disclaimer

Provided for authorised security testing, patch verification and defensive
programme work only. Use it exclusively against systems you own or have explicit
written permission to test. The authors accept no liability for misuse or for
any damage caused by this software. See `LICENSE`.
