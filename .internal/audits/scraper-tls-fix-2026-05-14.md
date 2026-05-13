# Scraper TLS Fix — Investigation & Design — 2026-05-14

**Author**: Sibling-T  
**Status**: INVESTIGATE-ONLY (no live scrape executed; parent gate required)  
**Date**: 2026-05-14

---

## Summary

The public Keeper documentation scraper is described as having stale data
due to TLS errors. This document captures the investigation findings,
diagnoses the most likely TLS error categories, and proposes a fix without
executing any live network operations.

---

## Script location finding

**No standalone `scripts/scrape-keeper-docs.py` (or similar) was found** in
the repository.

Searched paths:
- `scripts/` — contains `sync_upstream.py` (Commander capability extractor,
  NOT a doc scraper) and `with-msp-auth.sh`
- `keeper_manifest/` — no `scraper*`, `crawl*`, `fetch-docs*` found
- `docs/` — no `scraper*` found
- Repo root — no `scrape*` found

**Hypothesis**: The scraper may exist in:
1. A sibling sub-distribution (`keeper-manifest-mcp-server/`) that is not
   accessible from the main repo root (per L081 — sibling distribution
   surface).
2. A CI workflow file (`.github/workflows/`) that shells out to `curl` or
   `wget` rather than a Python script.
3. A `scripts/sync-keeper-docs.sh` shell script that may have a different
   naming convention.

**Action required from parent**: Confirm the scraper's actual path before
applying the TLS fix. This document proposes the fix template; parent
applies to the confirmed path.

---

## TLS error taxonomy for Python scrapers

When a Python script hits `https://docs.keeper.io/` (or similar) with TLS
errors, the failure mode is typically one of four categories:

### Category 1: Expired or untrusted certificate chain

**Symptom**:
```
ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED]
certificate verify failed: unable to get local issuer certificate (_ssl.c:...)
```

**Root cause**: The CA bundle bundled with Python's `certifi` package is
outdated. `certifi` ships a snapshot of Mozilla's trusted CA bundle; if
`certifi` is stale (e.g., `certifi==2022.*` in a requirements file), newer
CA certificates (or an intermediate CA rotation by Keeper) will fail
verification.

**Fix**:
```bash
pip install --upgrade certifi
```

In the scraper script:
```python
import ssl
import certifi
import urllib.request

ctx = ssl.create_default_context(cafile=certifi.where())
# Use ctx for all urllib.request / httpx / requests calls
```

For `requests`:
```python
import certifi
resp = requests.get(url, verify=certifi.where())
```

For `httpx`:
```python
import ssl, certifi
ssl_ctx = ssl.create_default_context(cafile=certifi.where())
client = httpx.Client(verify=ssl_ctx)
```

### Category 2: SNI mismatch or missing

**Symptom**:
```
ssl.SSLError: [SSL: WRONG_VERSION_NUMBER] wrong version number (_ssl.c:...)
# OR
ssl.SSLError: [SSL: TLSV1_ALERT_UNRECOGNIZED_NAME]
```

**Root cause**: The scraper connects to an IP without sending the correct
SNI (Server Name Indication) extension. The server serves a certificate for
a different hostname. Common when using `urllib.request.urlopen(url)` with
a hostname that maps to a CDN.

**Fix**:
```python
# Always use the DNS hostname, never raw IP
url = "https://docs.keeper.io/..."  # NOT "https://1.2.3.4/..."

# For httpx / aiohttp: hostname_checks_common_name is deprecated; use
# ssl.create_default_context() which enables SNI by default in Python 3.11+
```

### Category 3: Deprecated TLS version (TLS 1.0 / 1.1)

**Symptom**:
```
ssl.SSLError: [SSL: NO_PROTOCOLS_AVAILABLE]
# OR cipher suite failure in older Python + newer server
```

**Root cause**: Server dropped TLS 1.0/1.1 support; Python's `ssl` module
was built with an OpenSSL that defaults to `minimum_version = TLS1.0` (or
similar legacy config) and can't negotiate TLS 1.2/1.3.

**Fix**:
```python
ctx = ssl.create_default_context()
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
```

Python 3.10+ sets `TLSv1_2` as the minimum by default. If the scraper runs
in a CI image with Python 3.8/3.9, this may apply.

### Category 4: macOS certificate store not linked to Python

**Symptom** (macOS-specific):
```
ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED]
# Even though the cert is trusted in Keychain
```

**Root cause**: Python installed via `python.org` installer on macOS does NOT
link to the system Keychain. The `Install Certificates.command` script must
be run once after installation.

**Fix**: In CI, use `certifi` explicitly (Category 1 fix). In local dev,
run:
```bash
/Applications/Python\ 3.11/Install\ Certificates.command
```

---

## Recommended fix for `sync_upstream.py` (the observed scraper-adjacent script)

`scripts/sync_upstream.py` uses `subprocess.run(...)` to call Commander
CLI commands — it does not appear to make direct HTTPS requests. However,
Commander itself may make HTTPS calls to Keeper servers. Commander's
certificate verification uses Python's default `ssl` context.

If the TLS error manifests in `sync_upstream.py`'s Commander subprocess:

```python
# In sync_upstream.py, when running Commander subprocess:
env = os.environ.copy()
# Ensure certifi is used by Commander subprocess
env["SSL_CERT_FILE"] = certifi.where()
env["REQUESTS_CA_BUNDLE"] = certifi.where()  # for requests-based Commander paths
subprocess.run([...], env=env, check=True)
```

---

## Fix template for a standalone scraper (to apply when path is confirmed)

```python
"""Keeper docs scraper — TLS-hardened version."""
import ssl
import certifi
import httpx  # or requests, urllib.request

def make_ssl_context() -> ssl.SSLContext:
    """Create a TLS context with current CA bundle and TLS 1.2+ minimum."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx

# Usage with httpx:
ssl_ctx = make_ssl_context()
with httpx.Client(verify=ssl_ctx, follow_redirects=True) as client:
    resp = client.get("https://docs.keeper.io/secrets-manager/")
    resp.raise_for_status()

# Usage with requests:
import requests
resp = requests.get("https://docs.keeper.io/secrets-manager/", verify=certifi.where())
resp.raise_for_status()
```

---

## How to capture TLS errors from a future live run

If the scraper location is found, capture the error before running the fix:

```bash
# Run the scraper with verbose TLS debug output
PYTHONHTTPSVERIFY=1 python -W error::ssl.SSLError scripts/your-scraper.py 2>&1 \
  | tee .internal/evidence/msp-lab/590-scraper-tls-error-2026-05-14.err
```

Or:
```python
import ssl
ssl.set_default_verify_paths()  # prints what CA bundle Python is using
logging.basicConfig(level=logging.DEBUG)
import http.client
http.client.HTTPSConnection.debuglevel = 1
```

---

## Decision asks for parent

**T.3** (from status doc): No `scripts/scrape-keeper-docs.py` found.
1. Confirm the actual scraper path.
2. Once confirmed: apply the `certifi` + `ssl.TLSVersion.TLSv1_2` fix from
   §"Fix template" above to the confirmed file.
3. Run the scraper and capture output to `.internal/evidence/msp-lab/590-*`.
4. Verify stale data is resolved.

Live scrape execution is gated on parent confirmation and the live-apply
lane in the status doc.

---

## Evidence file

```
Demo/msp-lab/evidence/590-scraper-tls-investigation-2026-05-14.txt
Status: no live run; investigation-only
Finding: scraper script not found in repo; fix template provided
```
