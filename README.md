# SubSniff

Fast passive subdomain scanner. Finds subdomains from public sources without any active probing.

## Features

- 6 passive sources: crt.sh, HackerTarget, AlienVault OTX, CertSpotter, Anubis, RapidDNS
- Async for speed — queries all sources in parallel
- Clean CLI with colored output
- JSON output for scripting
- Save results to file
- Easy install: `pip install`

## Install

```bash
pip install .
```

Or run directly without install:

```bash
python -m subsniff example.com
```

## Usage

```bash
# Basic scan
subsniff example.com

# Verbose (show per-source stats)
subsniff example.com -v

# Specific sources only
subsniff example.com -s crt.sh hackertarget

# Save to file
subsniff example.com -o results.txt

# JSON output
subsniff example.com --json

# List available sources
subsniff --list-sources
```

## Sources

| Source | Description |
|--------|-------------|
| crt.sh | Certificate Transparency logs |
| hackertarget | HackerTarget DNS API |
| alienvault | AlienVault OTX passive DNS |
| certspotter | CertSpotter certificate monitor |
| anubis | Anubis-DB |
| rapiddns | RapidDNS lookup |

## Python API

```python
from subsniff.scanner import scan

result = scan("example.com")
print(f"Found {result['total']} subdomains")
for sub in result["subdomains"]:
    print(sub)
```

## License

MIT
