# Custom Bug Bounty Scanner

A **fully custom, high-performance vulnerability scanner** designed for bug bounty hunters. Built from scratch with async/parallel execution, modular architecture, and lightning-fast performance.

## Features

- **100% Custom Code**: Original implementation, not based on existing frameworks
- **High Performance**: 200+ concurrency, async execution, <10s total scan time
- **Modular Design**: Drag-and-drop modules into `/modules/` directory
- **18 Vulnerability Modules**: Covering ActiveVuln, PossibleVuln, and Info categories
- **Dual Output**: JSON reports + terminal tables with rich formatting
- **Per-Scope Logging**: Organized output by company/scope with timestamps
- **Interactive TUI Menu**: User-friendly text interface for all operations
- **OWASP Top 10 Mapping**: Automatic comparison of findings to OWASP vulnerabilities with CWE mappings

## Architecture

```
bbp-2/
├── scanner.py              # Core engine with dynamic module loading
├── tui_menu.py             # Interactive TUI menu interface
├── owasp_compare.py        # OWASP Top 10 comparison tool
├── modules/                # Vulnerability detection modules
│   ├── ssrf_param_finder.py
│   ├── exposed_file_finder.py
│   ├── takeover_indicator_scan.py
│   ├── wordpress_version_check.py
│   ├── mysql_banner_check.py
│   ├── ssh_version_probe.py
│   ├── html_comment_crawler.py
│   ├── smtp_banner_check.py
│   ├── cors_policy_checker.py
│   ├── nginx_version_check.py
│   ├── upload_endpoint_finder.py
│   ├── robots_sitemap_fetcher.py
│   ├── accessibility_structure_scan.py
│   ├── tls_info_collector.py
│   ├── xmlrpc_detector.py
│   ├── sourcemap_locator.py
│   ├── dir_enum_light.py
│   └── graphql_discovery.py
├── scans/                  # Output directory (auto-created)
└── requirements.txt
```

## Installation

```bash
# Clone or download the repository
cd bbp-2

# Install dependencies
pip install -r requirements.txt

# Make scanner executable
chmod +x scanner.py
```

## Usage

### Interactive TUI Menu (Recommended)

```bash
python tui_menu.py
```

Features:
- 🚀 Run new scans with guided input
- 🔧 Browse and manage modules
- 📊 View past scan results
- ⚙️ Configure settings
- 🔍 OWASP vulnerability comparison
- User-friendly menus and navigation

### Command-Line Mode

```bash
python scanner.py targets.txt
```

### Advanced Options

```bash
python scanner.py targets.txt --concurrency 300 --format both --output-dir ./results
```

### Command-Line Options

| Option | Default | Description |
|--------|---------|-------------|
| `--concurrency N` | 200 | Set concurrency level (max parallel tasks) |
| `--output-dir DIR` | ./scans | Directory for scan results |
| `--format FORMAT` | both | Output format: `json`, `table`, or `both` |
| `--type TYPE` | auto | Target type: `auto`, `domain`, or `url` |

### Scope File Format

Create a text file with one target per line:

```
# targets.txt
example.com
https://api.example.com
https://app.example.com/admin
subdomain.example.com
```

Lines starting with `#` are treated as comments.

## Module Interface

Each module implements either:

**Domain Scanner:**
```python
SEVERITY = "ActiveVuln"  # or "PossibleVuln" or "Info"

def scan_domain(domain: str) -> bool:
    # Scan logic here
    return True  # if vulnerability found
```

**URL Scanner:**
```python
SEVERITY = "Info"

async def scan_url(url: str) -> bool:
    # Async scan logic here
    return True  # if finding discovered
```

### Creating Custom Modules

1. Create a new `.py` file in `/modules/`
2. Implement `scan_domain()` or `scan_url()` (not both)
3. Set `SEVERITY` variable
4. Return `True` if vulnerability found, `False` otherwise
5. The scanner auto-detects and loads your module

## Module Categories

### ActiveVuln (Critical Findings)

| Module | Description |
|--------|-------------|
| `ssrf_param_finder` | Detects SSRF-vulnerable parameters |
| `exposed_file_finder` | Finds exposed sensitive files (.env, config, etc) |
| `takeover_indicator_scan` | Identifies subdomain takeover indicators |

### PossibleVuln (Potential Issues)

| Module | Description |
|--------|-------------|
| `wordpress_version_check` | Detects WordPress version |
| `mysql_banner_check` | Grabs MySQL version banner |
| `ssh_version_probe` | Probes SSH version |
| `html_comment_crawler` | Extracts sensitive HTML comments |
| `smtp_banner_check` | Checks SMTP server banners |
| `cors_policy_checker` | Detects CORS misconfigurations |
| `nginx_version_check` | Identifies NGINX version |
| `upload_endpoint_finder` | Discovers file upload endpoints |

### Info (Reconnaissance)

| Module | Description |
|--------|-------------|
| `robots_sitemap_fetcher` | Fetches robots.txt and sitemap.xml |
| `accessibility_structure_scan` | Analyzes page structure |
| `tls_info_collector` | Collects TLS/SSL certificate info |
| `xmlrpc_detector` | Detects WordPress XML-RPC |
| `sourcemap_locator` | Finds JavaScript source maps |
| `dir_enum_light` | Light directory enumeration |
| `graphql_discovery` | Discovers GraphQL endpoints |

## OWASP Top 10 Comparison

The scanner includes automatic mapping to OWASP Top 10 2021 vulnerabilities:

### Using OWASP Comparison

```bash
# Standalone mode
python owasp_compare.py

# Interactive menu
python owasp_compare.py --standalone
```

### Features

- **Automatic Mapping**: Findings automatically mapped to OWASP Top 10 categories
- **CWE Integration**: Each module mapped to relevant CWE (Common Weakness Enumeration)
- **Risk Scoring**: Aggregate risk scores based on severity and findings
- **Multiple Reports**:
  - Single scan analysis
  - Aggregate analysis across all scans
  - JSON export for integration
- **Coverage Visualization**: See which OWASP categories are covered

### OWASP Mappings

| OWASP Category | Scanner Modules |
|----------------|-----------------|
| A01 - Broken Access Control | cors_policy_checker, exposed_file_finder, dir_enum_light, upload_endpoint_finder |
| A02 - Cryptographic Failures | tls_info_collector, exposed_file_finder |
| A03 - Injection | ssrf_param_finder, graphql_discovery, upload_endpoint_finder |
| A05 - Security Misconfiguration | wordpress_version_check, nginx_version_check, mysql_banner_check, ssh_version_probe, smtp_banner_check, xmlrpc_detector, cors_policy_checker, robots_sitemap_fetcher |
| A06 - Vulnerable Components | wordpress_version_check, mysql_banner_check, ssh_version_probe, nginx_version_check, smtp_banner_check |
| A08 - Software Integrity Failures | sourcemap_locator, takeover_indicator_scan |
| A10 - SSRF | ssrf_param_finder |

### Example Output

```
OWASP Top 10 Coverage
┌──────────────┬─────────────────────────────────────┬────────────┬────────────┐
│ OWASP ID     │ Category                            │ Severity   │ Findings   │
├──────────────┼─────────────────────────────────────┼────────────┼────────────┤
│ ✓ A01:2021   │ Broken Access Control               │ Critical   │ 5          │
│ ✓ A08:2021   │ Software and Data Integrity         │ Critical   │ 2          │
│ ○ A09:2021   │ Security Logging and Monitoring     │ Medium     │ -          │
└──────────────┴─────────────────────────────────────┴────────────┴────────────┘

Risk Score: 28 (HIGH)
```

## Performance Notes

- **Async Architecture**: All modules use `asyncio` for non-blocking execution
- **Connection Pooling**: Reuses connections via `aiohttp.TCPConnector`
- **Timeout Control**: 2-5 second timeouts prevent hanging
- **Parallel Execution**: `asyncio.gather()` runs all checks simultaneously
- **No Blocking Calls**: CPU-intensive operations run in executor
- **Optimized Limits**: Per-host and global connection limits prevent overwhelming targets

### Performance Benchmarks

Typical performance on 10 targets with all 18 modules:

- **Module Loading**: <100ms
- **Execution**: 3-8 seconds (depends on network latency)
- **Total Checks**: 180+ (10 targets × 18 modules)
- **Concurrency**: 200 simultaneous requests

## Output

### JSON Report

Saved to `scans/<scope_name>/<timestamp>/report.json`:

```json
{
  "scope": "example",
  "scan_date": "2025-11-18T...",
  "total_checks": 180,
  "findings": 15,
  "modules": [
    {
      "name": "exposed_file_finder",
      "severity": "ActiveVuln",
      "scan_type": "url",
      "execution_time": 0.823,
      "findings": [
        {
          "target": "https://example.com",
          "found": true,
          "timestamp": "2025-11-18T..."
        }
      ]
    }
  ]
}
```

### Terminal Table

Rich-formatted table showing:
- Module name
- Severity level
- Scan type (domain/url)
- Number of findings
- Execution time

## Security Considerations

This tool is designed for **authorized security testing only**:

- Always obtain written permission before scanning
- Respect rate limits and scope boundaries
- Use `--concurrency` responsibly to avoid DoS
- Follow responsible disclosure practices
- Comply with bug bounty program rules

## Troubleshooting

**No modules loaded:**
```bash
# Ensure modules directory exists and contains .py files
ls -la modules/
```

**Slow performance:**
```bash
# Increase concurrency (carefully)
python scanner.py targets.txt --concurrency 300
```

**Connection errors:**
- Check network connectivity
- Verify targets are reachable
- Some modules require specific ports (22, 25, 3306, etc.)

**Missing dependencies:**
```bash
pip install -r requirements.txt
```

## License

Custom-built for bug bounty research and authorized security testing.

## Disclaimer

This tool is for educational and authorized security testing purposes only. Users are responsible for complying with all applicable laws and obtaining proper authorization before scanning any targets.
