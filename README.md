# SiteProbe

SiteProbe inspects URLs and domain inventories using DNS and ordinary HTTP responses. It reports redirect hops, server and edge indicators, and observed WAF signatures in a terminal table or CSV. A missing signature leaves WAF presence undetermined.

## Install

Use Python 3.10 or later and curl on Linux or macOS.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

## Run

```sh
python siteprobe.py example.com
python siteprobe.py --dns-only example.com
python siteprobe.py -f domains.csv -o report.csv --workers 8
python siteprobe.py -f domains.csv -o report.csv --resume
python siteprobe.py -f domains.csv --compare report.csv -o current.csv --table
```

Input files can contain one target per line or a CSV with a `DOMAIN.Name`, `url`, or other recognized target column. Use `--column NAME` to select a different column. Include `--table` to display the terminal report alongside the CSV.

The CSV records one row per target in input order and stores per-hop details as JSON in the `hops` column. Resume uses the same input order and probe settings. The report includes URL paths and query strings.

Each hop lists its matched WAF and security-service rules. **Product-specific** means one source identifies a WAF product. **Corroborated** means multiple sources on that hop identify the same product. **Security-service** covers signals such as bot or challenge features. These labels describe the observed evidence and do not verify enforcement. In CSV, look for `waf_assessment` inside each hop.

Each HTTP hop shows the negotiated HTTP version, timings in milliseconds, and any cache headers that were returned. DNS timing comes from curl's connection lookup. Connect and TLS timings are phase durations, and time to first byte and total transfer time are measured from the start of that hop's request. `Cache-Status`, `Age`, and vendor cache headers are recorded as observed.

Each hop reports its TLS outcome. HTTPS can show `verified`, `verification failed`, `skipped (-k)`, or `no TLS connection`. Plain HTTP and DNS-only probes record `not requested`. When curl exposes the peer certificate, SiteProbe reports the leaf subject common name (CN), issuer, UTC expiry, days remaining, and SHA-256 fingerprint where available. Certificate details require curl 7.88 or newer with a backend that supports `%{certs}`. The final hop's HTTP, cache, and TLS data also appear in dedicated `final_*` CSV columns, including `final_cert_cn`.

`--compare BASELINE.csv` matches a new run to a previous SiteProbe CSV by normalized target URL. It uses the most recent observation for duplicate baseline URLs. The table shows the matched baseline timestamp and any observed changes in redirect destinations, CNAME chains, edge providers, TLS outcomes, or peer certificates. The CSV records the comparison in `comparison_status`, `baseline_checked_utc`, and `changes`. Certificate changes require certificate observations from both runs. Resume a comparison with the same baseline content. Older CSVs can still be used as baselines or resumed in their original layout. Start a new output CSV to get the dedicated telemetry and comparison columns.

Use `-e` for domain and IP registration, `--network` for PTR and origin ASN, and `-g` for IP location. These options query external services. Run `python siteprobe.py --help` for all options.
