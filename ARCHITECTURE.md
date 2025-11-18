# Architecture Summary

## System Design

### Core Engine (`scanner.py`)

**Components:**

1. **ScanModule Class**
   - Encapsulates module metadata
   - Tracks execution time and results
   - Stores severity level and scan type

2. **BugBountyScanner Class**
   - Dynamic module loader with introspection
   - Async task scheduler with semaphore-based concurrency
   - Dual output formatter (JSON + Rich tables)
   - Per-scope logging with timestamps

**Key Design Decisions:**

- **Async-First**: All I/O operations use `asyncio` for maximum parallelism
- **Semaphore Control**: Limits concurrent tasks to prevent resource exhaustion
- **Dynamic Loading**: Uses `importlib` to load modules at runtime
- **Auto-Detection**: Introspects modules to find `scan_domain` or `scan_url`
- **Graceful Degradation**: Individual module failures don't crash entire scan

### Module Interface

**Contract:**
```python
# Domain Scanner
def scan_domain(domain: str) -> bool:
    pass

# URL Scanner
async def scan_url(url: str) -> bool:
    pass
```

**Rules:**
- Module must implement exactly ONE function (not both)
- Return `True` if vulnerability/finding detected
- Return `False` otherwise
- Optional: Define `SEVERITY` variable ("ActiveVuln", "PossibleVuln", "Info")

### Data Flow

```
1. Load scope file → Parse targets
2. Initialize scanner → Set concurrency
3. Load modules dynamically → Introspect functions
4. For each target:
   - Determine type (domain vs URL)
   - Select applicable modules
   - Create async tasks
5. Execute via asyncio.gather() → Parallel execution
6. Collect results → Aggregate findings
7. Generate reports → JSON + Table output
```

### Performance Optimizations

**Network Layer:**
- `aiohttp.TCPConnector` with connection pooling
- DNS caching (TTL 300s)
- Per-host connection limits
- Global connection limits
- SSL verification disabled for speed (can enable for security)

**Execution Layer:**
- `asyncio.gather()` for parallel task execution
- Semaphore limiting prevents resource exhaustion
- Timeout guards on all network operations
- Sync functions run in thread executor

**Module Design:**
- No recursion
- No blocking calls
- No sleeps
- Minimal CPU processing
- Early returns on negative results

### Concurrency Model

```
┌─────────────────────────────────────────┐
│  Scanner (200 concurrent tasks max)     │
├─────────────────────────────────────────┤
│                                         │
│  ┌──────┐  ┌──────┐  ┌──────┐         │
│  │Task 1│  │Task 2│  │Task N│  ...    │
│  │Mod A │  │Mod B │  │Mod C │         │
│  │Tgt 1 │  │Tgt 1 │  │Tgt 2 │         │
│  └──────┘  └──────┘  └──────┘         │
│                                         │
│  Semaphore limits active tasks         │
│  Tasks execute in parallel             │
│  Results collected asynchronously      │
└─────────────────────────────────────────┘
```

### Module Categories

**1. ActiveVuln (Immediate Security Impact)**
- SSRF parameter detection
- Exposed sensitive files
- Subdomain takeover indicators

**2. PossibleVuln (Potential Vulnerabilities)**
- Version disclosure (WordPress, MySQL, SSH, NGINX, SMTP)
- CORS misconfigurations
- Sensitive HTML comments
- Upload endpoint discovery

**3. Info (Reconnaissance)**
- Robots.txt / Sitemap
- Page structure analysis
- TLS certificate info
- XML-RPC detection
- Source map discovery
- Directory enumeration
- GraphQL endpoint discovery

### Output Structure

```
scans/
└── <scope_name>/
    └── <timestamp>/
        └── report.json

Example:
scans/
└── example_targets/
    └── 20251118_143052/
        └── report.json
```

**Report Schema:**
```json
{
  "scope": "string",
  "scan_date": "ISO8601",
  "total_checks": "number",
  "findings": "number",
  "modules": [
    {
      "name": "string",
      "severity": "ActiveVuln|PossibleVuln|Info",
      "scan_type": "domain|url",
      "execution_time": "float",
      "findings": [
        {
          "target": "string",
          "found": "boolean",
          "timestamp": "ISO8601"
        }
      ]
    }
  ]
}
```

### Extensibility

**Adding New Modules:**

1. Create file in `modules/` directory
2. Implement interface function
3. Add `SEVERITY` constant
4. Scanner auto-detects on next run

**No Core Changes Required:**
- Module loader uses introspection
- No registration needed
- No import statements required
- Pure plugin architecture

### Error Handling

**Graceful Degradation:**
- Module load errors → Skip module, continue scan
- Module execution errors → Skip that target-module combo
- Timeout errors → Logged, don't block other tasks
- Network errors → Caught per-module, don't propagate

**Logging:**
- Load errors printed to console
- Execution errors printed with context
- Timeout warnings printed
- Results printed in real-time

### Security Considerations

**Built-in Protections:**
- Timeout guards prevent infinite hangs
- Semaphore prevents resource exhaustion
- SSL errors caught and handled
- No command injection vectors
- No eval/exec usage

**Responsible Use:**
- Designed for authorized testing only
- Respects concurrency limits
- No aggressive retry logic
- Fails gracefully on errors

### Scalability

**Current Limits:**
- 200 concurrent tasks (configurable)
- 5-second timeout per module
- 10-second target total scan time
- Unlimited targets (memory permitting)

**Scaling Up:**
- Increase `--concurrency` for faster scans
- Decrease timeouts for quicker failures
- Add more modules for broader coverage
- Use multiple processes for massive scale

### Dependencies

**Minimal Footprint:**
- `aiohttp`: Async HTTP client (required)
- `rich`: Terminal formatting (optional, fallback available)
- Python 3.7+ (asyncio support)

**No Heavy Dependencies:**
- No Selenium/browser automation
- No ML/AI libraries
- No database requirements
- No framework lock-in
