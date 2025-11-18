# Interactive TUI & OWASP Comparison Guide

## TUI Menu Overview

The Interactive TUI provides a user-friendly interface for all scanner operations.

### Launching the TUI

```bash
python tui_menu.py
```

### Main Menu Options

```
╔════════════════════════════════════════╗
║   Bug Bounty Scanner - Main Menu      ║
╠════════════════════════════════════════╣
║                                        ║
║  1. 🚀 Run New Scan                    ║
║  2. 🔧 Module Manager                  ║
║  3. 📊 View Past Scans                 ║
║  4. ⚙️  Configure Settings              ║
║  5. 🔍 OWASP Comparison                ║
║  6. 📋 Show Current Config             ║
║  7. ❌ Exit                            ║
║                                        ║
╚════════════════════════════════════════╝
```

## 1. Run New Scan

Interactive scan workflow:

1. **Choose input method:**
   - `file`: Load targets from a text file
   - `manual`: Enter targets interactively

2. **Configure scan:**
   - Uses current settings (concurrency, output format, etc.)
   - Shows summary before starting

3. **Execute scan:**
   - Real-time progress display
   - Module loading and execution
   - Results saved automatically

### Example Flow

```
Input method: file
Enter target file path: targets.txt
✓ Loaded 10 targets
Scope: targets
Concurrency: 200

Start scan? Yes

[Scan executes...]

✓ Scan Complete!
```

## 2. Module Manager

Browse and inspect all available scanner modules.

### Features

- View all 18 vulnerability detection modules
- See module status and type (domain/url)
- Inspect module details (severity, description)
- Quick reference for module capabilities

### Module Details View

```
Module: ssrf_param_finder
Severity: ActiveVuln

SSRF Parameter Finder - ActiveVuln
Detects potential SSRF-vulnerable parameters in URLs
```

## 3. View Past Scans

Review historical scan results.

### Features

- List all past scans (sorted by date, newest first)
- Shows up to 20 most recent scans
- View detailed scan reports
- See findings by module with execution times

### Scan Details

```
Scan Report
Scope: example_company
Date: 2025-11-18T10:30:00
Total Checks: 180
Findings: 15

┌─────────────────┬──────────┬──────────┬─────────┐
│ Module          │ Severity │ Findings │ Time(s) │
├─────────────────┼──────────┼──────────┼─────────┤
│ exposed_files   │ Critical │ 3        │ 0.823   │
│ cors_checker    │ High     │ 2        │ 0.456   │
└─────────────────┴──────────┴──────────┴─────────┘
```

## 4. Configure Settings

Adjust scanner parameters without command-line args.

### Configurable Settings

| Setting | Default | Options |
|---------|---------|---------|
| Concurrency | 200 | Any integer (50-500 recommended) |
| Output Directory | ./scans | Any valid path |
| Output Format | both | json, table, both |
| Target Type | auto | auto, domain, url |

### Settings Persistence

Settings persist during the current TUI session.
They reset to defaults when you restart the TUI.

## 5. OWASP Comparison

Direct integration with the OWASP comparison tool.

Launches `owasp_compare.py` in interactive mode with full menu access.

---

## OWASP Comparison Tool

### Standalone Usage

```bash
# Quick analysis of latest scan
python owasp_compare.py

# Interactive menu
python owasp_compare.py --standalone
```

### Interactive Menu

```
╔═══════════════════════════════╗
║   OWASP Comparison Tool       ║
╠═══════════════════════════════╣
║                               ║
║  1. 📊 Analyze Single Scan     ║
║  2. 📈 Aggregate Analysis      ║
║  3. 💾 Export OWASP Report     ║
║  4. 📋 View OWASP Reference    ║
║  5. 🔙 Back / Exit            ║
║                               ║
╚═══════════════════════════════╝
```

## Analyze Single Scan

Maps findings from one scan to OWASP Top 10 2021.

### Report Sections

1. **Summary Table**
   - All OWASP Top 10 categories
   - Coverage indicators (✓ = findings, ○ = none)
   - Severity levels
   - Finding counts

2. **Detailed Findings**
   - Findings grouped by OWASP category
   - Module names and severity
   - CWE (Common Weakness Enumeration) codes
   - Finding counts per module

### Example Output

```
OWASP Top 10 Coverage
┌──────────────┬──────────────────────────┬──────────┬──────────┐
│ OWASP ID     │ Category                 │ Severity │ Findings │
├──────────────┼──────────────────────────┼──────────┼──────────┤
│ ✓ A01:2021   │ Broken Access Control    │ Critical │ 5        │
│ ○ A02:2021   │ Cryptographic Failures   │ High     │ -        │
│ ✓ A03:2021   │ Injection                │ Critical │ 2        │
│ ✓ A08:2021   │ Software Integrity       │ Critical │ 3        │
│ ✓ A10:2021   │ SSRF                     │ High     │ 1        │
└──────────────┴──────────────────────────┴──────────┴──────────┘

╭─────────────────── A01:2021 ───────────────────╮
│ Broken Access Control                          │
│ Access control enforces policy...              │
│                                                │
│ • cors_policy_checker ([PossibleVuln]) - 2    │
│   CWE: CWE-942: Overly Permissive CORS        │
│ • exposed_file_finder ([ActiveVuln]) - 3      │
│   CWE: CWE-200: Information Exposure          │
╰────────────────────────────────────────────────╯
```

## Aggregate Analysis

Analyzes all scans together for trend identification.

### Features

- Combines findings from all historical scans
- Calculates total findings per OWASP category
- Computes aggregate risk scores
- Shows overall risk level

### Risk Scoring

**Formula:** `Findings × Severity Weight`

Severity Weights:
- Critical: 4
- High: 3
- Medium: 2
- Low: 1

**Risk Levels:**
- 0-20: LOW
- 21-50: MEDIUM
- 51-100: HIGH
- 100+: CRITICAL

### Example Aggregate Report

```
Aggregate OWASP Analysis
Total Scans Analyzed: 5

┌──────────────┬──────────────────────┬────────────┬────────────┐
│ OWASP ID     │ Category             │ Findings   │ Risk Score │
├──────────────┼──────────────────────┼────────────┼────────────┤
│ ✓ A01:2021   │ Broken Access        │ 25         │ 100        │
│ ✓ A05:2021   │ Misconfiguration     │ 18         │ 54         │
│ ✓ A06:2021   │ Vulnerable Components│ 12         │ 36         │
└──────────────┴──────────────────────┴────────────┴────────────┘

Total Risk Score: 190
Risk Level: CRITICAL
```

## Export OWASP Report

Export comparison to JSON for integration with other tools.

### JSON Structure

```json
{
  "scan_info": {
    "scope": "example_company",
    "scan_date": "2025-11-18T10:30:00",
    "total_checks": 180,
    "total_findings": 15
  },
  "owasp_mappings": {
    "A01:2021": {
      "name": "Broken Access Control",
      "severity": "Critical",
      "description": "...",
      "findings": [
        {
          "module": "cors_policy_checker",
          "severity": "PossibleVuln",
          "findings_count": 2,
          "findings": [...]
        }
      ]
    }
  },
  "generated_at": "2025-11-18T11:00:00"
}
```

### Export Workflow

1. Select scan to export
2. Choose output filename (default: `owasp_report_<scope>.json`)
3. File saved to current directory

## OWASP Reference

Quick reference to all OWASP Top 10 2021 categories.

### Information Provided

- OWASP ID (e.g., A01:2021)
- Category name
- Severity level
- Number of scanner modules mapped to each category

---

## Tips & Best Practices

### TUI Navigation

- Use number keys to select menu options
- Press `b` to go back in sub-menus
- Press Enter to continue after viewing reports
- Use Ctrl+C to exit at any time

### Workflow Recommendations

1. **First Time Setup:**
   ```
   TUI → Configure Settings → Set concurrency/output
   ```

2. **Running Scans:**
   ```
   TUI → Run New Scan → file → targets.txt
   ```

3. **Reviewing Results:**
   ```
   TUI → View Past Scans → Select scan → View details
   ```

4. **Security Analysis:**
   ```
   TUI → OWASP Comparison → Analyze Single Scan
   ```

5. **Trend Analysis:**
   ```
   OWASP Tool → Aggregate Analysis (all scans)
   ```

### Performance

- Start with default concurrency (200)
- Increase to 300-500 for faster scans on good networks
- Decrease to 50-100 if experiencing timeouts
- Use `json` output format for fastest execution

### Module Selection

- All modules run by default
- Use Module Manager to understand what each does
- Check OWASP Reference to see coverage gaps

### Report Management

- Scans organized by scope name
- Each scan timestamped automatically
- Old scans never deleted automatically
- Use aggregate analysis to track improvements

---

## Troubleshooting

**TUI not launching:**
```bash
# Check rich is installed
pip install --upgrade rich

# Verify scanner.py exists
ls -la scanner.py
```

**No past scans shown:**
```bash
# Check scans directory exists
ls -la scans/

# Run a scan first
python scanner.py targets.txt
```

**OWASP tool shows no data:**
- Must run scans with JSON output first
- Check `scans/` directory has subdirectories with `report.json` files
- Use `--format both` or `--format json` when running scans

**Settings not saving:**
- Settings only persist during current TUI session
- Use command-line args for permanent configuration
- Or modify default values in the script

---

## Keyboard Shortcuts

| Key | Action |
|-----|--------|
| 1-7 | Select menu option |
| b | Back to previous menu |
| Enter | Continue / Confirm |
| Ctrl+C | Exit / Cancel |

---

## Integration Examples

### Export for Jira/GitHub Issues

```bash
python owasp_compare.py --standalone
# Select: Export OWASP Report
# Upload JSON to issue tracker
```

### Continuous Monitoring

```bash
# Run daily scan
python scanner.py daily_targets.txt

# Weekly aggregate analysis
python owasp_compare.py --standalone
# Select: Aggregate Analysis
```

### Bug Bounty Workflow

```bash
# Initial reconnaissance
python tui_menu.py
# 1 → Run New Scan → company_targets.txt

# Review findings
# 3 → View Past Scans

# Map to OWASP for report
# 5 → OWASP Comparison → Export JSON

# Use JSON in bug bounty submission
```

That's it! Enjoy the interactive experience! 🎯
