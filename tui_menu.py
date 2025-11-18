#!/usr/bin/env python3
"""
Interactive TUI Menu for Bug Bounty Scanner
Provides a user-friendly interface for scanner operations
"""

import asyncio
import json
import os
import sys
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.prompt import Prompt, Confirm
    from rich.layout import Layout
    from rich.text import Text
    from rich import box
except ImportError:
    print("[!] Error: rich library required for TUI")
    print("    Install: pip install rich")
    sys.exit(1)

# Import scanner module
try:
    from scanner import BugBountyScanner
except ImportError:
    print("[!] Error: scanner.py not found")
    sys.exit(1)


class ScannerTUI:
    """Interactive TUI for Bug Bounty Scanner"""

    def __init__(self):
        self.console = Console()
        self.scanner_dir = Path(".")
        self.modules_dir = Path("./modules")
        self.scans_dir = Path("./scans")
        self.config = {
            "concurrency": 200,
            "output_dir": "./scans",
            "output_format": "both",
            "target_type": "auto"
        }
        self.available_modules = []
        self.enabled_modules = []

    def clear_screen(self):
        """Clear terminal screen"""
        os.system('clear' if os.name != 'nt' else 'cls')

    def show_banner(self):
        """Display application banner"""
        banner = """
╔══════════════════════════════════════════════════════════╗
║                                                          ║
║     🎯  Bug Bounty Scanner - Interactive TUI  🎯         ║
║                                                          ║
║     High-Performance Vulnerability Scanner              ║
║     200+ Concurrency | 18 Modules | <10s Scans          ║
║                                                          ║
╚══════════════════════════════════════════════════════════╝
        """
        self.console.print(banner, style="bold cyan")

    def show_main_menu(self):
        """Display main menu"""
        table = Table(show_header=False, box=box.ROUNDED, border_style="cyan")
        table.add_column("Option", style="cyan bold", width=5)
        table.add_column("Description", style="white")

        table.add_row("1", "🚀 Run New Scan")
        table.add_row("2", "🔧 Module Manager")
        table.add_row("3", "📊 View Past Scans")
        table.add_row("4", "⚙️  Configure Settings")
        table.add_row("5", "🔍 OWASP Comparison")
        table.add_row("6", "📋 Show Current Config")
        table.add_row("7", "❌ Exit")

        panel = Panel(table, title="[bold yellow]Main Menu[/bold yellow]", border_style="yellow")
        self.console.print("\n", panel)

    def load_modules_list(self):
        """Load available modules from modules directory"""
        self.available_modules = []
        if not self.modules_dir.exists():
            return

        for file in self.modules_dir.glob("*.py"):
            if not file.name.startswith("_"):
                self.available_modules.append(file.stem)

    async def run_scan(self):
        """Run a new scan"""
        self.clear_screen()
        self.show_banner()

        self.console.print("\n[bold cyan]═══ Run New Scan ═══[/bold cyan]\n")

        # Get target file or manual input
        choice = Prompt.ask(
            "Input method",
            choices=["file", "manual"],
            default="file"
        )

        targets = []

        if choice == "file":
            target_file = Prompt.ask("Enter target file path")
            if not Path(target_file).exists():
                self.console.print(f"[red]✗ File not found: {target_file}[/red]")
                Prompt.ask("Press Enter to continue")
                return

            with open(target_file, 'r') as f:
                targets = [line.strip() for line in f if line.strip() and not line.startswith('#')]

            scope_name = Path(target_file).stem
        else:
            self.console.print("\n[yellow]Enter targets (one per line, empty line to finish):[/yellow]")
            while True:
                target = Prompt.ask("Target (or press Enter to finish)", default="")
                if not target:
                    break
                targets.append(target)

            scope_name = Prompt.ask("Enter scope name", default="manual_scan")

        if not targets:
            self.console.print("[red]✗ No targets provided[/red]")
            Prompt.ask("Press Enter to continue")
            return

        # Show scan summary
        self.console.print(f"\n[green]✓ Loaded {len(targets)} targets[/green]")
        self.console.print(f"[cyan]Scope: {scope_name}[/cyan]")
        self.console.print(f"[cyan]Concurrency: {self.config['concurrency']}[/cyan]")
        self.console.print(f"[cyan]Output: {self.config['output_dir']}[/cyan]\n")

        if not Confirm.ask("Start scan?", default=True):
            return

        # Initialize and run scanner
        self.console.print("\n[yellow]Initializing scanner...[/yellow]\n")

        scanner = BugBountyScanner(
            concurrency=self.config['concurrency'],
            output_dir=self.config['output_dir']
        )

        loaded = scanner.load_modules(str(self.modules_dir))
        if loaded == 0:
            self.console.print("[red]✗ No modules loaded[/red]")
            Prompt.ask("Press Enter to continue")
            return

        # Run scan
        await scanner.scan_targets(targets, target_type=self.config['target_type'])

        # Generate report
        scanner.generate_report(scope_name, output_format=self.config['output_format'])

        self.console.print("\n[bold green]✓ Scan Complete![/bold green]")
        Prompt.ask("\nPress Enter to continue")

    def module_manager(self):
        """Manage scanner modules"""
        self.clear_screen()
        self.show_banner()

        self.load_modules_list()

        while True:
            self.console.print("\n[bold cyan]═══ Module Manager ═══[/bold cyan]\n")

            # Display modules
            table = Table(box=box.ROUNDED, border_style="cyan")
            table.add_column("#", style="cyan", width=4)
            table.add_column("Module Name", style="white")
            table.add_column("Status", style="green")

            for i, module in enumerate(self.available_modules, 1):
                status = "✓ Active" if module in self.enabled_modules else "○ Available"
                style = "green" if module in self.enabled_modules else "dim"
                table.add_row(str(i), module, status, style=style)

            self.console.print(table)

            self.console.print(f"\n[yellow]Total modules: {len(self.available_modules)}[/yellow]")
            self.console.print("\n[cyan]Options:[/cyan]")
            self.console.print("  [1-N] - View module details")
            self.console.print("  [b]   - Back to main menu")

            choice = Prompt.ask("Select option", default="b")

            if choice.lower() == 'b':
                break

            try:
                idx = int(choice) - 1
                if 0 <= idx < len(self.available_modules):
                    self.show_module_details(self.available_modules[idx])
            except ValueError:
                continue

    def show_module_details(self, module_name: str):
        """Show details for a specific module"""
        module_file = self.modules_dir / f"{module_name}.py"

        if not module_file.exists():
            return

        # Read module file
        with open(module_file, 'r') as f:
            content = f.read()

        # Extract docstring and severity
        lines = content.split('\n')
        docstring = []
        severity = "Unknown"

        in_docstring = False
        for line in lines:
            if '"""' in line or "'''" in line:
                if in_docstring:
                    break
                in_docstring = True
                docstring.append(line.strip('"""').strip("'''").strip())
            elif in_docstring:
                docstring.append(line.strip())
            elif 'SEVERITY' in line:
                severity = line.split('=')[1].strip().strip('"').strip("'")

        self.console.print(f"\n[bold yellow]Module: {module_name}[/bold yellow]")
        self.console.print(f"[cyan]Severity: {severity}[/cyan]")
        self.console.print(f"\n[white]{''.join(docstring)}[/white]")

        Prompt.ask("\nPress Enter to continue")

    def view_past_scans(self):
        """View previous scan results"""
        self.clear_screen()
        self.show_banner()

        self.console.print("\n[bold cyan]═══ Past Scans ═══[/bold cyan]\n")

        if not self.scans_dir.exists():
            self.console.print("[yellow]No scans found[/yellow]")
            Prompt.ask("Press Enter to continue")
            return

        # Collect all scan reports
        scans = []
        for scope_dir in self.scans_dir.iterdir():
            if scope_dir.is_dir():
                for scan_dir in scope_dir.iterdir():
                    if scan_dir.is_dir():
                        report_file = scan_dir / "report.json"
                        if report_file.exists():
                            scans.append({
                                'scope': scope_dir.name,
                                'timestamp': scan_dir.name,
                                'path': report_file
                            })

        if not scans:
            self.console.print("[yellow]No scans found[/yellow]")
            Prompt.ask("Press Enter to continue")
            return

        # Sort by timestamp (newest first)
        scans.sort(key=lambda x: x['timestamp'], reverse=True)

        # Display scans
        table = Table(box=box.ROUNDED, border_style="cyan")
        table.add_column("#", style="cyan", width=4)
        table.add_column("Scope", style="yellow")
        table.add_column("Timestamp", style="white")
        table.add_column("Path", style="dim")

        for i, scan in enumerate(scans[:20], 1):  # Show last 20
            table.add_row(
                str(i),
                scan['scope'],
                scan['timestamp'],
                str(scan['path'])
            )

        self.console.print(table)
        self.console.print(f"\n[yellow]Showing {min(len(scans), 20)} most recent scans[/yellow]")

        self.console.print("\n[cyan]Options:[/cyan]")
        self.console.print("  [1-N] - View scan details")
        self.console.print("  [b]   - Back to main menu")

        choice = Prompt.ask("Select option", default="b")

        if choice.lower() != 'b':
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(scans):
                    self.view_scan_details(scans[idx]['path'])
            except ValueError:
                pass

    def view_scan_details(self, report_path: Path):
        """View details of a specific scan"""
        with open(report_path, 'r') as f:
            report = json.load(f)

        self.console.print(f"\n[bold yellow]Scan Report[/bold yellow]")
        self.console.print(f"[cyan]Scope: {report['scope']}[/cyan]")
        self.console.print(f"[cyan]Date: {report['scan_date']}[/cyan]")
        self.console.print(f"[cyan]Total Checks: {report['total_checks']}[/cyan]")
        self.console.print(f"[cyan]Findings: {report['findings']}[/cyan]\n")

        if report['modules']:
            table = Table(box=box.ROUNDED, border_style="green")
            table.add_column("Module", style="cyan")
            table.add_column("Severity", style="yellow")
            table.add_column("Findings", style="green")
            table.add_column("Time (s)", style="white")

            for module in report['modules']:
                table.add_row(
                    module['name'],
                    module['severity'],
                    str(len(module['findings'])),
                    str(module['execution_time'])
                )

            self.console.print(table)

        Prompt.ask("\nPress Enter to continue")

    def configure_settings(self):
        """Configure scanner settings"""
        self.clear_screen()
        self.show_banner()

        self.console.print("\n[bold cyan]═══ Configure Settings ═══[/bold cyan]\n")

        # Show current settings
        table = Table(box=box.ROUNDED, border_style="cyan")
        table.add_column("Setting", style="cyan")
        table.add_column("Current Value", style="yellow")

        for key, value in self.config.items():
            table.add_row(key, str(value))

        self.console.print(table)

        self.console.print("\n[yellow]Modify settings:[/yellow]\n")

        # Concurrency
        new_concurrency = Prompt.ask(
            "Concurrency level",
            default=str(self.config['concurrency'])
        )
        try:
            self.config['concurrency'] = int(new_concurrency)
        except ValueError:
            pass

        # Output directory
        self.config['output_dir'] = Prompt.ask(
            "Output directory",
            default=self.config['output_dir']
        )

        # Output format
        self.config['output_format'] = Prompt.ask(
            "Output format",
            choices=["json", "table", "both"],
            default=self.config['output_format']
        )

        # Target type
        self.config['target_type'] = Prompt.ask(
            "Target type",
            choices=["auto", "domain", "url"],
            default=self.config['target_type']
        )

        self.console.print("\n[green]✓ Settings updated[/green]")
        Prompt.ask("Press Enter to continue")

    def show_current_config(self):
        """Display current configuration"""
        self.clear_screen()
        self.show_banner()

        self.console.print("\n[bold cyan]═══ Current Configuration ═══[/bold cyan]\n")

        table = Table(box=box.ROUNDED, border_style="cyan", show_header=True)
        table.add_column("Setting", style="cyan bold")
        table.add_column("Value", style="yellow")

        for key, value in self.config.items():
            table.add_row(key.replace('_', ' ').title(), str(value))

        # Add system info
        table.add_row("Modules Directory", str(self.modules_dir))
        table.add_row("Scans Directory", str(self.scans_dir))

        self.load_modules_list()
        table.add_row("Available Modules", str(len(self.available_modules)))

        self.console.print(table)
        Prompt.ask("\nPress Enter to continue")

    def run_owasp_comparison(self):
        """Launch OWASP comparison tool"""
        self.console.print("\n[yellow]Launching OWASP Comparison Tool...[/yellow]\n")

        # Check if owasp_compare.py exists
        if not Path("owasp_compare.py").exists():
            self.console.print("[red]✗ owasp_compare.py not found[/red]")
            Prompt.ask("Press Enter to continue")
            return

        # Run OWASP comparison
        os.system("python owasp_compare.py")
        Prompt.ask("\nPress Enter to continue")

    async def run(self):
        """Main TUI loop"""
        while True:
            self.clear_screen()
            self.show_banner()
            self.show_main_menu()

            choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "5", "6", "7"])

            if choice == "1":
                await self.run_scan()
            elif choice == "2":
                self.module_manager()
            elif choice == "3":
                self.view_past_scans()
            elif choice == "4":
                self.configure_settings()
            elif choice == "5":
                self.run_owasp_comparison()
            elif choice == "6":
                self.show_current_config()
            elif choice == "7":
                self.console.print("\n[yellow]Thanks for using Bug Bounty Scanner! 🎯[/yellow]\n")
                break


def main():
    """Entry point"""
    try:
        tui = ScannerTUI()
        asyncio.run(tui.run())
    except KeyboardInterrupt:
        print("\n\n[!] Interrupted by user")
        sys.exit(0)


if __name__ == "__main__":
    main()
