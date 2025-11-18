#!/usr/bin/env python3
"""
Custom Bug Bounty Scanner Engine
High-performance async vulnerability scanner with dynamic module loading
"""

import asyncio
import importlib.util
import inspect
import json
import time
from pathlib import Path
from typing import List, Dict, Any, Callable, Optional
from datetime import datetime
from urllib.parse import urlparse
import sys

# Optional pretty table for terminal output
try:
    from rich.console import Console
    from rich.table import Table
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False


class ScanModule:
    """Represents a loaded scan module with metadata"""

    def __init__(self, name: str, func: Callable, scan_type: str, severity: str = "Info"):
        self.name = name
        self.func = func
        self.scan_type = scan_type  # 'domain' or 'url'
        self.severity = severity
        self.results = []
        self.execution_time = 0.0


class BugBountyScanner:
    """Main scanner engine with async execution and dynamic module loading"""

    def __init__(self, concurrency: int = 200, output_dir: str = "./scans"):
        self.concurrency = concurrency
        self.output_dir = Path(output_dir)
        self.modules: List[ScanModule] = []
        self.semaphore = asyncio.Semaphore(concurrency)
        self.total_checks = 0
        self.vulnerabilities_found = 0

    def load_modules(self, module_dir: str = "./modules") -> int:
        """Dynamically load all modules from directory"""
        module_path = Path(module_dir)

        if not module_path.exists():
            print(f"[!] Module directory {module_dir} does not exist")
            return 0

        loaded = 0
        for file in module_path.glob("*.py"):
            if file.name.startswith("_"):
                continue

            try:
                # Load module dynamically
                spec = importlib.util.spec_from_file_location(file.stem, file)
                if spec and spec.loader:
                    module = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(module)

                    # Introspect to find scan functions
                    scan_func = None
                    scan_type = None

                    if hasattr(module, 'scan_domain'):
                        scan_func = module.scan_domain
                        scan_type = 'domain'
                    elif hasattr(module, 'scan_url'):
                        scan_func = module.scan_url
                        scan_type = 'url'

                    if scan_func and scan_type:
                        # Extract severity if available
                        severity = getattr(module, 'SEVERITY', 'Info')

                        scan_module = ScanModule(
                            name=file.stem,
                            func=scan_func,
                            scan_type=scan_type,
                            severity=severity
                        )
                        self.modules.append(scan_module)
                        loaded += 1
                        print(f"[+] Loaded: {file.stem} (type={scan_type}, severity={severity})")
                    else:
                        print(f"[!] Skipped {file.name}: No scan_domain or scan_url function")

            except Exception as e:
                print(f"[!] Error loading {file.name}: {e}")

        return loaded

    async def execute_module(self, module: ScanModule, target: str) -> bool:
        """Execute a single module with timeout and error handling"""
        async with self.semaphore:
            try:
                start = time.perf_counter()

                # Check if function is async or sync
                if inspect.iscoroutinefunction(module.func):
                    result = await asyncio.wait_for(module.func(target), timeout=5.0)
                else:
                    # Run sync function in executor to avoid blocking
                    loop = asyncio.get_event_loop()
                    result = await asyncio.wait_for(
                        loop.run_in_executor(None, module.func, target),
                        timeout=5.0
                    )

                module.execution_time = time.perf_counter() - start

                if result:
                    module.results.append({
                        'target': target,
                        'found': True,
                        'timestamp': datetime.now().isoformat()
                    })
                    self.vulnerabilities_found += 1
                    return True

                return False

            except asyncio.TimeoutError:
                print(f"[!] Timeout: {module.name} on {target}")
                return False
            except Exception as e:
                print(f"[!] Error in {module.name} on {target}: {e}")
                return False
            finally:
                self.total_checks += 1

    async def scan_targets(self, targets: List[str], target_type: str = 'auto'):
        """Scan all targets with all applicable modules"""
        print(f"\n[*] Starting scan with {len(self.modules)} modules")
        print(f"[*] Concurrency: {self.concurrency}")
        print(f"[*] Targets: {len(targets)}")

        start_time = time.perf_counter()

        # Separate modules by type
        domain_modules = [m for m in self.modules if m.scan_type == 'domain']
        url_modules = [m for m in self.modules if m.scan_type == 'url']

        tasks = []

        for target in targets:
            # Auto-detect target type if needed
            if target_type == 'auto':
                if target.startswith(('http://', 'https://')):
                    applicable_modules = url_modules
                else:
                    applicable_modules = domain_modules
            elif target_type == 'domain':
                applicable_modules = domain_modules
            else:
                applicable_modules = url_modules

            # Create task for each module-target combination
            for module in applicable_modules:
                tasks.append(self.execute_module(module, target))

        # Execute all tasks in parallel
        print(f"\n[*] Executing {len(tasks)} checks...")
        await asyncio.gather(*tasks, return_exceptions=True)

        elapsed = time.perf_counter() - start_time
        print(f"\n[✓] Scan complete in {elapsed:.2f}s")
        print(f"[✓] Total checks: {self.total_checks}")
        print(f"[✓] Vulnerabilities/Findings: {self.vulnerabilities_found}")

        return elapsed

    def generate_report(self, scope_name: str, output_format: str = 'both'):
        """Generate scan report in JSON and/or terminal table format"""

        # Prepare report data
        report = {
            'scope': scope_name,
            'scan_date': datetime.now().isoformat(),
            'total_checks': self.total_checks,
            'findings': self.vulnerabilities_found,
            'modules': []
        }

        for module in self.modules:
            if module.results:
                report['modules'].append({
                    'name': module.name,
                    'severity': module.severity,
                    'scan_type': module.scan_type,
                    'execution_time': round(module.execution_time, 3),
                    'findings': module.results
                })

        # Create scope directory
        scope_dir = self.output_dir / scope_name / datetime.now().strftime("%Y%m%d_%H%M%S")
        scope_dir.mkdir(parents=True, exist_ok=True)

        # JSON output
        if output_format in ('json', 'both'):
            json_file = scope_dir / "report.json"
            with open(json_file, 'w') as f:
                json.dump(report, f, indent=2)
            print(f"\n[+] JSON report saved: {json_file}")

        # Terminal table output
        if output_format in ('table', 'both'):
            self._print_table_report(report)

        return report

    def _print_table_report(self, report: Dict[str, Any]):
        """Print formatted table report to terminal"""

        if RICH_AVAILABLE:
            console = Console()
            table = Table(title=f"Scan Report - {report['scope']}")
            table.add_column("Module", style="cyan")
            table.add_column("Severity", style="yellow")
            table.add_column("Type", style="magenta")
            table.add_column("Findings", style="green")
            table.add_column("Time (s)", style="blue")

            for module in report['modules']:
                table.add_row(
                    module['name'],
                    module['severity'],
                    module['scan_type'],
                    str(len(module['findings'])),
                    str(module['execution_time'])
                )

            console.print(table)
        else:
            # Fallback to simple table
            print("\n" + "="*80)
            print(f"SCAN REPORT - {report['scope']}")
            print("="*80)
            print(f"{'Module':<30} {'Severity':<15} {'Type':<10} {'Findings':<10} {'Time(s)'}")
            print("-"*80)

            for module in report['modules']:
                print(f"{module['name']:<30} {module['severity']:<15} {module['scan_type']:<10} {len(module['findings']):<10} {module['execution_time']:.3f}")

            print("="*80)


async def main():
    """Main entry point"""

    if len(sys.argv) < 2:
        print("""
Custom Bug Bounty Scanner
Usage:
    python scanner.py <scope_file> [options]

Options:
    --concurrency N    Set concurrency level (default: 200)
    --output-dir DIR   Set output directory (default: ./scans)
    --format FORMAT    Output format: json, table, both (default: both)
    --type TYPE        Target type: auto, domain, url (default: auto)

Example:
    python scanner.py targets.txt --concurrency 200 --format both

Scope file format (one per line):
    example.com
    https://api.example.com
    subdomain.example.com
        """)
        sys.exit(1)

    # Parse arguments
    scope_file = sys.argv[1]
    concurrency = 200
    output_dir = "./scans"
    output_format = "both"
    target_type = "auto"

    i = 2
    while i < len(sys.argv):
        if sys.argv[i] == '--concurrency' and i + 1 < len(sys.argv):
            concurrency = int(sys.argv[i + 1])
            i += 2
        elif sys.argv[i] == '--output-dir' and i + 1 < len(sys.argv):
            output_dir = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == '--format' and i + 1 < len(sys.argv):
            output_format = sys.argv[i + 1]
            i += 2
        elif sys.argv[i] == '--type' and i + 1 < len(sys.argv):
            target_type = sys.argv[i + 1]
            i += 2
        else:
            i += 1

    # Load targets
    try:
        with open(scope_file, 'r') as f:
            targets = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    except FileNotFoundError:
        print(f"[!] Scope file not found: {scope_file}")
        sys.exit(1)

    if not targets:
        print("[!] No targets found in scope file")
        sys.exit(1)

    # Initialize scanner
    scope_name = Path(scope_file).stem
    scanner = BugBountyScanner(concurrency=concurrency, output_dir=output_dir)

    # Load modules
    loaded = scanner.load_modules("./modules")
    if loaded == 0:
        print("[!] No modules loaded. Exiting.")
        sys.exit(1)

    # Run scan
    await scanner.scan_targets(targets, target_type=target_type)

    # Generate report
    scanner.generate_report(scope_name, output_format=output_format)


if __name__ == "__main__":
    asyncio.run(main())
