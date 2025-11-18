# Quick Start Guide

## Installation (30 seconds)

```bash
cd bbp-2
pip install -r requirements.txt
```

## Basic Usage

### Option 1: Interactive TUI (Recommended)

```bash
# Launch interactive menu
python tui_menu.py
```

The TUI provides:
- Guided scan setup
- Module management
- Past scan viewer
- OWASP comparison
- Settings configuration

### Option 2: Command Line

```bash
# Create a target file
cat > my_targets.txt << EOF
example.com
https://target.com
https://api.target.com
EOF

# Run scan
python scanner.py my_targets.txt
```

## Results

Scan results are saved in:
```
scans/<scope_name>/<timestamp>/report.json
```

Plus real-time terminal output with findings.

## OWASP Comparison

After running scans, compare findings to OWASP Top 10:

```bash
# Analyze latest scan
python owasp_compare.py

# Interactive menu with more options
python owasp_compare.py --standalone
```

Features:
- Maps findings to OWASP Top 10 2021
- Shows CWE (Common Weakness Enumeration) codes
- Calculates aggregate risk scores
- Export to JSON for reporting

## Performance Tips

**Faster scans:**
```bash
python scanner.py targets.txt --concurrency 300
```

**Only JSON output (faster):**
```bash
python scanner.py targets.txt --format json
```

**Custom output directory:**
```bash
python scanner.py targets.txt --output-dir ./results
```

## Module Development (5 minutes)

Create `modules/my_check.py`:

```python
SEVERITY = "Info"

async def scan_url(url: str) -> bool:
    # Your detection logic
    if "something_interesting" in url:
        print(f"[FOUND] Interesting finding on {url}")
        return True
    return False
```

Scanner automatically loads it on next run. No registration needed.

## Example Output

```
[+] Loaded: 18 modules
[*] Starting scan with 18 modules
[*] Concurrency: 200
[*] Targets: 10

[*] Executing 180 checks...
[EXPOSED] Found exposed files on https://example.com: .env, config.php
[CORS] Dangerous CORS policy on https://api.example.com
[NGINX] Server header on https://example.com: nginx/1.18.0
...

[✓] Scan complete in 6.23s
[✓] Total checks: 180
[✓] Vulnerabilities/Findings: 15

┏━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━┓
┃ Module                ┃ Severity   ┃ Type   ┃ Findings ┃ Time (s) ┃
┡━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━┩
│ exposed_file_finder   │ ActiveVuln │ url    │ 2        │ 0.823    │
│ cors_policy_checker   │ PossibleVn │ url    │ 1        │ 0.456    │
│ nginx_version_check   │ PossibleVn │ url    │ 8        │ 0.234    │
...
└───────────────────────┴────────────┴────────┴──────────┴──────────┘
```

## Common Workflows

**Bug Bounty Program:**
```bash
# 1. Create scope file from program
cat > acme_corp.txt << EOF
acme.com
app.acme.com
api.acme.com
EOF

# 2. Run scan
python scanner.py acme_corp.txt --concurrency 200

# 3. Check results
cat scans/acme_corp/*/report.json
```

**Continuous Monitoring:**
```bash
# Run daily scans
crontab -e
0 2 * * * cd /path/to/bbp-2 && python scanner.py targets.txt
```

**Integration with Other Tools:**
```bash
# Scan subdomains from subfinder
subfinder -d example.com -silent > subs.txt
python scanner.py subs.txt --format json

# Parse results
jq '.modules[] | select(.severity=="ActiveVuln")' scans/subs/*/report.json
```

## Troubleshooting

**Import errors:**
```bash
pip install --upgrade aiohttp rich
```

**Slow scans on many targets:**
```bash
# Increase concurrency
python scanner.py targets.txt --concurrency 500
```

**No modules loaded:**
```bash
# Check modules directory
ls -la modules/*.py
# Each file should have scan_domain or scan_url function
```

That's it! Happy hunting! 🎯
