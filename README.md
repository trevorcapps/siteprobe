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
```

Input files can contain one target per line or a CSV with a `DOMAIN.Name`, `url`, or other recognized target column. Use `--column NAME` to select a different column. Include `--table` to display the terminal report alongside the CSV.

The CSV records one row per target in input order and stores per-hop details as JSON in the `hops` column. Resume uses the same input order and probe settings. The report includes URL paths and query strings.

Each hop lists its matched WAF and security-service rules. **Product-specific** means one source identifies a WAF product. **Corroborated** means multiple sources on that hop identify the same product. **Security-service** covers signals such as bot or challenge features. These labels describe the observed evidence and do not verify enforcement. In CSV, look for `waf_assessment` inside each hop.

Each hop also reports its TLS outcome. HTTPS can show `verified`, `verification failed`, `skipped (-k)`, or `no TLS connection`. Plain HTTP and DNS-only probes record `not requested`.

Use `-e` for domain and IP registration, `--network` for PTR and origin ASN, and `-g` for IP location. These options query external services. Run `python siteprobe.py --help` for all options.
