# Diffuzz

A web fuzzer that uses response diffing to find vulnerabilities. Instead of relying on hardcoded values or regex patterns, Diffuzz uses [HTTPDiff](https://github.com/WillIWas123/HTTPDiff) to detect any deviation in behaviour — status, reason phrase, headers, body, redirects, errors or latency — catching issues that simpler tools and even manual testing miss.

## Install

```
pip install diffuzz
```

Or install from source alongside its siblings:

```
pip install -e ../HTTPDiff -e ../HTTPInsert -e .
```

Requires Python 3.9+, [HTTPDiff](https://github.com/WillIWas123/HTTPDiff) >=5 and [HTTPInsert](https://github.com/WillIWas123/HTTPInsert) >=5.

## Why

Most fuzzing tools rely on hardcoded values or regexes for differentiating responses. This misses subtle deviations — a changed header, a slightly different error message, a few extra bytes in the body. Diffuzz calibrates a baseline from random payloads and flags any response that deviates, then confirms findings by re-verifying them and recalibrating when the baseline drifts.

## Usage

```
$ diffuzz -u https://example.site/endpoint?param=value -w wordlists/sqli.txt
[INFO] Starting DualSniper scan: 1 insertion point(s), 10 threads, output=pretty
  [200] [query/param] 'value' vs "value' or '1'='1"
        changed (p1/p2): body=0/25
[INFO] Scan complete: 1 finding(s) in 2.3s
```

Findings print to stdout; logs go to stderr, so piping is clean:

```
diffuzz ... -of payloads | sort -u
diffuzz ... -of json     > findings.jsonl
```

### Choosing what to fuzz

- A `FUZZ` marker anywhere in the request (path, query, headers, body, method, SNI) is used if present — each occurrence is its own insertion point.
- Otherwise `--scan-query`, `--scan-path`, `--scan-headers`, `--scan-body` select locations. With none given, every default insertion point is used.
- Structured bodies (JSON, form, XML, multipart) are automatically discovered.

## Scan types

Pick one with `--scan-type` (default `DualSniper`). **Dual** variants compare two payloads against each other; plain variants compare a payload against the baseline.

| Scan type | Points per request | Payloads per line |
|-----------|--------------------|-------------------|
| Sniper / DualSniper | one point at a time | 1 (Dual: `p1§§§§p2`) |
| BatteringRam / DualBatteringRam | all points, same payload | 1 (Dual: `p1§§§§p2`) |
| PitchFork / DualPitchFork | all points, one each | one per point (Dual: two sets) |
| ClusterBomb / DualClusterBomb | all points, cartesian product | one per point |

## Wordlist formats

- **Sniper / BatteringRam** — one payload per line.
- **PitchFork / ClusterBomb** — one payload per insertion point per line, separated by `§§§§`. PitchFork pairs columns line-by-line; ClusterBomb fuzzes the cartesian product.
- **DualSniper / DualBatteringRam** — two payloads to compare: `payload1§§§§payload2`.
- **DualPitchFork** — two payload sets flattened: `set1_ip1§§§§set1_ip2§§§§set2_ip1§§§§set2_ip2`.
- **DualClusterBomb** — a `(p1, p2)` pair per point, flattened: `p1§§§§p2§§§§p1§§§§p2...`

Prefix a line with `URLENCODED:` to have its payloads URL-decoded before use.

## Timing verification

Add `--timing` to replay every job in a serial phase after the main scan finishes:

```
diffuzz -u 'https://example.test/?q=value' -w pairs.txt --timing
```

Each timing trial sends control/candidate/control, with at least three trials. Every trial must exceed `--timing-threshold` (default 500 ms) in the same direction. `--timing-cooldown` (default 1000 ms) separates trials.

This isolates requests from concurrent scan traffic. The extra pass can be expensive, especially for ClusterBomb. Timing findings indicate repeatable differences, not proof of a particular vulnerability.

## Help

```
usage: diffuzz [-h] (--url URL | --request REQUEST) [--version]
               --wordlist WORDLIST [--method METHOD]
               [--header HEADER [HEADER ...]] [--body BODY]
               [--https] [--sni SNI] [--proxy PROXY] [--threads THREADS]
               [--allow-redirects] [--verify] [--disable-encoding]
               [--preserve-framing]
               [--output-format {pretty,json,payloads}] [--json]
               [--payloads-only] [--output OUTPUT] [--no-color]
               [--verbose] [--debug] [--quiet]
               [--timing] [--timing-threshold MS] [--timing-cooldown MS]
               [--scan-query] [--scan-path] [--scan-headers] [--scan-body]
               [--scan-type SCAN_TYPE]
               [--sleep SLEEP] [--calibration-sleep CALIBRATION_SLEEP]
               [--timeout TIMEOUT] [--ignore-errors]
               [--max-recalibrations MAX_RECALIBRATIONS]
               [--no-analyze-all]
               [--num-calibrations NUM_CALIBRATIONS]
               [--num-verifications NUM_VERIFICATIONS]
               [--max-baselines MAX_BASELINES]

options:
  -h, --help            show this help message and exit
  --version             show program's version number and exit

  --wordlist, -w        wordlist of payloads

target:
  --url, -u             target URL (use FUZZ as the insertion marker)
  --request, -r         file containing a raw HTTP request

request:
  --method, -m          HTTP method override
  --header              additional headers (repeatable)
  --body, -b            request body
  --https, --tls        use HTTPS
  --sni                 override TLS SNI (may contain FUZZ)
  --proxy, -p           HTTP proxy
  --threads, -t         concurrent workers (default 10)
  --allow-redirects     follow redirects
  --verify              verify SSL certificates
  --disable-encoding    disable default URL-encoding of payloads
  --preserve-framing    preserve explicit Content-Length / Transfer-Encoding

output:
  --output-format, -of  pretty | json | payloads
  --json, -j            shortcut for --output-format json
  --payloads-only, -po  shortcut for --output-format payloads
  --output, -o          write findings to a file
  --no-color            disable coloured output

verbosity:
  --verbose, -v
  --debug, -d
  --quiet, -q           suppress calibration/progress logs

timing:
  --timing              replay all jobs in an isolated serial timing phase
  --timing-threshold    minimum repeatable timing difference in ms (default 500)
  --timing-cooldown     pause between timing trials in ms (default 1000)

scan:
  --scan-query          fuzz query parameters
  --scan-path           fuzz path segments
  --scan-headers        fuzz headers
  --scan-body           fuzz body fields
  --scan-type           Sniper, DualSniper, PitchFork, DualPitchFork,
                        ClusterBomb, DualClusterBomb, BatteringRam, DualBatteringRam
  --sleep, -s           delay between scan requests (ms)
  --calibration-sleep   delay between calibration requests (ms)
  --timeout             request timeout (seconds)
  --ignore-errors       ignore errors during calibration

analyzer:
  --max-recalibrations  max baseline retries per candidate before marking inconclusive
  --no-analyze-all      skip body analysis if content length is static
  --num-calibrations    number of calibration requests
  --num-verifications   number of times to re-verify a finding
  --max-baselines       max calibrated baselines in memory (0 = no limit)
```

## Disclaimer

Beta software for authorised security testing only. You are responsible for how you use it.

## License

MIT
