#!/usr/bin/env python3
"""
OWASP Vulnerability Comparison Tool
Maps scan findings to OWASP Top 10 vulnerabilities and generates comparison reports
"""

import json
import sys
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Any
from collections import defaultdict

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.prompt import Prompt
    from rich import box
    from rich.text import Text
except ImportError:
    print("[!] Error: rich library required")
    print("    Install: pip install rich")
    sys.exit(1)


# OWASP Top 10 2021 Mapping
OWASP_TOP_10 = {
    "A01:2021": {
        "name": "Broken Access Control",
        "description": "Access control enforces policy such that users cannot act outside of their intended permissions",
        "severity": "Critical",
        "modules": [
            "cors_policy_checker",
            "exposed_file_finder",
            "dir_enum_light",
            "upload_endpoint_finder"
        ]
    },
    "A02:2021": {
        "name": "Cryptographic Failures",
        "description": "Failures related to cryptography which often lead to exposure of sensitive data",
        "severity": "High",
        "modules": [
            "tls_info_collector",
            "exposed_file_finder"
        ]
    },
    "A03:2021": {
        "name": "Injection",
        "description": "Application is vulnerable to injection attacks (SQL, NoSQL, OS command, etc.)",
        "severity": "Critical",
        "modules": [
            "ssrf_param_finder",
            "graphql_discovery",
            "upload_endpoint_finder"
        ]
    },
    "A04:2021": {
        "name": "Insecure Design",
        "description": "Risks related to design and architectural flaws",
        "severity": "High",
        "modules": [
            "cors_policy_checker",
            "accessibility_structure_scan"
        ]
    },
    "A05:2021": {
        "name": "Security Misconfiguration",
        "description": "Missing appropriate security hardening or improperly configured permissions",
        "severity": "High",
        "modules": [
            "wordpress_version_check",
            "nginx_version_check",
            "mysql_banner_check",
            "ssh_version_probe",
            "smtp_banner_check",
            "xmlrpc_detector",
            "cors_policy_checker",
            "robots_sitemap_fetcher"
        ]
    },
    "A06:2021": {
        "name": "Vulnerable and Outdated Components",
        "description": "Using components with known vulnerabilities",
        "severity": "High",
        "modules": [
            "wordpress_version_check",
            "mysql_banner_check",
            "ssh_version_probe",
            "nginx_version_check",
            "smtp_banner_check"
        ]
    },
    "A07:2021": {
        "name": "Identification and Authentication Failures",
        "description": "Confirmation of user's identity, authentication, and session management",
        "severity": "High",
        "modules": [
            "upload_endpoint_finder",
            "dir_enum_light"
        ]
    },
    "A08:2021": {
        "name": "Software and Data Integrity Failures",
        "description": "Code and infrastructure that does not protect against integrity violations",
        "severity": "Critical",
        "modules": [
            "sourcemap_locator",
            "takeover_indicator_scan"
        ]
    },
    "A09:2021": {
        "name": "Security Logging and Monitoring Failures",
        "description": "Without logging and monitoring, breaches cannot be detected",
        "severity": "Medium",
        "modules": []
    },
    "A10:2021": {
        "name": "Server-Side Request Forgery (SSRF)",
        "description": "SSRF flaws occur when web app fetches remote resource without validating user-supplied URL",
        "severity": "High",
        "modules": [
            "ssrf_param_finder"
        ]
    }
}

# Additional CWE Mappings
CWE_MAPPINGS = {
    "ssrf_param_finder": ["CWE-918: Server-Side Request Forgery"],
    "exposed_file_finder": ["CWE-200: Exposure of Sensitive Information", "CWE-538: File and Directory Information Exposure"],
    "takeover_indicator_scan": ["CWE-350: Reliance on Reverse DNS Resolution"],
    "cors_policy_checker": ["CWE-942: Overly Permissive Cross-domain Whitelist"],
    "wordpress_version_check": ["CWE-200: Information Exposure"],
    "mysql_banner_check": ["CWE-200: Information Exposure"],
    "ssh_version_probe": ["CWE-200: Information Exposure"],
    "nginx_version_check": ["CWE-200: Information Exposure"],
    "smtp_banner_check": ["CWE-200: Information Exposure"],
    "html_comment_crawler": ["CWE-615: Information Exposure Through Comments"],
    "upload_endpoint_finder": ["CWE-434: Unrestricted Upload of File with Dangerous Type"],
    "xmlrpc_detector": ["CWE-749: Exposed Dangerous Method or Function"],
    "sourcemap_locator": ["CWE-540: Information Exposure Through Source Code"],
    "graphql_discovery": ["CWE-200: Information Exposure"],
    "dir_enum_light": ["CWE-548: Information Exposure Through Directory Listing"]
}


class OWASPComparator:
    """OWASP Vulnerability Comparison and Analysis Tool"""

    def __init__(self):
        self.console = Console()
        self.scans_dir = Path("./scans")

    def load_scan_reports(self) -> List[Dict[str, Any]]:
        """Load all available scan reports"""
        reports = []

        if not self.scans_dir.exists():
            return reports

        for scope_dir in self.scans_dir.iterdir():
            if scope_dir.is_dir():
                for scan_dir in scope_dir.iterdir():
                    if scan_dir.is_dir():
                        report_file = scan_dir / "report.json"
                        if report_file.exists():
                            try:
                                with open(report_file, 'r') as f:
                                    report = json.load(f)
                                    report['_path'] = str(report_file)
                                    reports.append(report)
                            except Exception as e:
                                self.console.print(f"[red]Error loading {report_file}: {e}[/red]")

        return reports

    def map_findings_to_owasp(self, report: Dict[str, Any]) -> Dict[str, List[str]]:
        """Map scan findings to OWASP Top 10 categories"""
        owasp_findings = defaultdict(list)

        for module in report.get('modules', []):
            module_name = module['name']

            # Find which OWASP categories this module maps to
            for owasp_id, owasp_data in OWASP_TOP_10.items():
                if module_name in owasp_data['modules']:
                    if module['findings']:
                        owasp_findings[owasp_id].append({
                            'module': module_name,
                            'severity': module['severity'],
                            'findings_count': len(module['findings']),
                            'findings': module['findings']
                        })

        return dict(owasp_findings)

    def generate_owasp_report(self, report: Dict[str, Any]):
        """Generate OWASP comparison report for a single scan"""
        self.console.print(f"\n[bold cyan]{'='*70}[/bold cyan]")
        self.console.print(f"[bold yellow]OWASP Top 10 Comparison Report[/bold yellow]")
        self.console.print(f"[bold cyan]{'='*70}[/bold cyan]\n")

        self.console.print(f"[cyan]Scope:[/cyan] {report['scope']}")
        self.console.print(f"[cyan]Scan Date:[/cyan] {report['scan_date']}")
        self.console.print(f"[cyan]Total Findings:[/cyan] {report['findings']}\n")

        owasp_mapping = self.map_findings_to_owasp(report)

        if not owasp_mapping:
            self.console.print("[yellow]No OWASP-mapped findings detected[/yellow]")
            return

        # Create summary table
        summary_table = Table(title="OWASP Top 10 Coverage", box=box.ROUNDED, border_style="cyan")
        summary_table.add_column("OWASP ID", style="cyan bold", width=12)
        summary_table.add_column("Category", style="yellow", width=35)
        summary_table.add_column("Severity", style="red bold", width=10)
        summary_table.add_column("Findings", style="green", width=10)

        for owasp_id, owasp_data in OWASP_TOP_10.items():
            findings_count = sum(f['findings_count'] for f in owasp_mapping.get(owasp_id, []))
            status = "✓" if owasp_id in owasp_mapping else "○"

            style = "green" if owasp_id in owasp_mapping else "dim"
            summary_table.add_row(
                f"{status} {owasp_id}",
                owasp_data['name'],
                owasp_data['severity'],
                str(findings_count) if findings_count > 0 else "-",
                style=style
            )

        self.console.print(summary_table)

        # Detailed findings
        if owasp_mapping:
            self.console.print(f"\n[bold yellow]Detailed Findings by OWASP Category:[/bold yellow]\n")

            for owasp_id, findings in owasp_mapping.items():
                owasp_data = OWASP_TOP_10[owasp_id]

                panel_content = f"[yellow]{owasp_data['name']}[/yellow]\n"
                panel_content += f"[dim]{owasp_data['description']}[/dim]\n\n"

                for finding in findings:
                    panel_content += f"[cyan]• {finding['module']}[/cyan] "
                    panel_content += f"([{finding['severity']}]) - "
                    panel_content += f"[green]{finding['findings_count']} findings[/green]\n"

                    # Show CWE mappings if available
                    if finding['module'] in CWE_MAPPINGS:
                        panel_content += f"  [dim]CWE: {', '.join(CWE_MAPPINGS[finding['module']])}[/dim]\n"

                panel = Panel(
                    panel_content.strip(),
                    title=f"[bold red]{owasp_id}[/bold red]",
                    border_style="red",
                    expand=False
                )
                self.console.print(panel)

    def generate_aggregate_report(self, reports: List[Dict[str, Any]]):
        """Generate aggregate OWASP report across multiple scans"""
        self.console.print(f"\n[bold cyan]{'='*70}[/bold cyan]")
        self.console.print(f"[bold yellow]Aggregate OWASP Analysis[/bold yellow]")
        self.console.print(f"[bold cyan]{'='*70}[/bold cyan]\n")

        self.console.print(f"[cyan]Total Scans Analyzed:[/cyan] {len(reports)}\n")

        # Aggregate findings
        aggregate_owasp = defaultdict(lambda: defaultdict(int))
        total_findings_by_category = defaultdict(int)

        for report in reports:
            owasp_mapping = self.map_findings_to_owasp(report)
            for owasp_id, findings in owasp_mapping.items():
                for finding in findings:
                    aggregate_owasp[owasp_id][finding['module']] += finding['findings_count']
                    total_findings_by_category[owasp_id] += finding['findings_count']

        # Create aggregate table
        agg_table = Table(title="Aggregate OWASP Findings", box=box.ROUNDED, border_style="cyan")
        agg_table.add_column("OWASP ID", style="cyan bold", width=12)
        agg_table.add_column("Category", style="yellow", width=35)
        agg_table.add_column("Total Findings", style="green", width=15)
        agg_table.add_column("Risk Score", style="red bold", width=12)

        for owasp_id, owasp_data in OWASP_TOP_10.items():
            findings_count = total_findings_by_category.get(owasp_id, 0)

            # Calculate risk score (findings * severity weight)
            severity_weights = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
            risk_score = findings_count * severity_weights.get(owasp_data['severity'], 1)

            status = "✓" if findings_count > 0 else "○"
            style = "green" if findings_count > 0 else "dim"

            agg_table.add_row(
                f"{status} {owasp_id}",
                owasp_data['name'],
                str(findings_count) if findings_count > 0 else "-",
                str(risk_score) if risk_score > 0 else "-",
                style=style
            )

        self.console.print(agg_table)

        # Risk summary
        total_risk = sum(
            total_findings_by_category[oid] *
            {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}.get(OWASP_TOP_10[oid]['severity'], 1)
            for oid in total_findings_by_category
        )

        self.console.print(f"\n[bold]Total Risk Score:[/bold] [red]{total_risk}[/red]")

        # Risk level
        if total_risk > 100:
            risk_level = "CRITICAL"
            color = "red"
        elif total_risk > 50:
            risk_level = "HIGH"
            color = "yellow"
        elif total_risk > 20:
            risk_level = "MEDIUM"
            color = "cyan"
        else:
            risk_level = "LOW"
            color = "green"

        self.console.print(f"[bold]Risk Level:[/bold] [{color}]{risk_level}[/{color}]\n")

    def export_json_report(self, report: Dict[str, Any], output_file: str):
        """Export OWASP comparison to JSON"""
        owasp_mapping = self.map_findings_to_owasp(report)

        export_data = {
            "scan_info": {
                "scope": report['scope'],
                "scan_date": report['scan_date'],
                "total_checks": report['total_checks'],
                "total_findings": report['findings']
            },
            "owasp_mappings": {},
            "generated_at": datetime.now().isoformat()
        }

        for owasp_id, findings in owasp_mapping.items():
            export_data["owasp_mappings"][owasp_id] = {
                "name": OWASP_TOP_10[owasp_id]['name'],
                "severity": OWASP_TOP_10[owasp_id]['severity'],
                "description": OWASP_TOP_10[owasp_id]['description'],
                "findings": findings
            }

        with open(output_file, 'w') as f:
            json.dump(export_data, f, indent=2)

        self.console.print(f"\n[green]✓ Report exported to: {output_file}[/green]")

    def interactive_menu(self):
        """Interactive menu for OWASP comparison"""
        while True:
            self.console.print("\n[bold cyan]═══ OWASP Comparison Tool ═══[/bold cyan]\n")

            table = Table(show_header=False, box=box.ROUNDED, border_style="cyan")
            table.add_column("Option", style="cyan bold", width=5)
            table.add_column("Description", style="white")

            table.add_row("1", "📊 Analyze Single Scan")
            table.add_row("2", "📈 Aggregate Analysis (All Scans)")
            table.add_row("3", "💾 Export OWASP Report (JSON)")
            table.add_row("4", "📋 View OWASP Top 10 Reference")
            table.add_row("5", "🔙 Back to Main Menu / Exit")

            self.console.print(table)

            choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "5"])

            if choice == "1":
                self.analyze_single_scan()
            elif choice == "2":
                self.analyze_all_scans()
            elif choice == "3":
                self.export_scan_report()
            elif choice == "4":
                self.view_owasp_reference()
            elif choice == "5":
                break

    def analyze_single_scan(self):
        """Analyze a single scan report"""
        reports = self.load_scan_reports()

        if not reports:
            self.console.print("\n[yellow]No scan reports found[/yellow]")
            Prompt.ask("Press Enter to continue")
            return

        # Display available scans
        self.console.print("\n[yellow]Available Scans:[/yellow]\n")
        for i, report in enumerate(reports, 1):
            self.console.print(f"[cyan]{i}.[/cyan] {report['scope']} - {report['scan_date']}")

        choice = Prompt.ask(f"\nSelect scan (1-{len(reports)})", default="1")

        try:
            idx = int(choice) - 1
            if 0 <= idx < len(reports):
                self.generate_owasp_report(reports[idx])
        except ValueError:
            self.console.print("[red]Invalid selection[/red]")

        Prompt.ask("\nPress Enter to continue")

    def analyze_all_scans(self):
        """Analyze all scans"""
        reports = self.load_scan_reports()

        if not reports:
            self.console.print("\n[yellow]No scan reports found[/yellow]")
            Prompt.ask("Press Enter to continue")
            return

        self.generate_aggregate_report(reports)
        Prompt.ask("\nPress Enter to continue")

    def export_scan_report(self):
        """Export OWASP report to JSON"""
        reports = self.load_scan_reports()

        if not reports:
            self.console.print("\n[yellow]No scan reports found[/yellow]")
            Prompt.ask("Press Enter to continue")
            return

        # Display available scans
        self.console.print("\n[yellow]Available Scans:[/yellow]\n")
        for i, report in enumerate(reports, 1):
            self.console.print(f"[cyan]{i}.[/cyan] {report['scope']} - {report['scan_date']}")

        choice = Prompt.ask(f"\nSelect scan (1-{len(reports)})", default="1")

        try:
            idx = int(choice) - 1
            if 0 <= idx < len(reports):
                output_file = Prompt.ask(
                    "Output filename",
                    default=f"owasp_report_{reports[idx]['scope']}.json"
                )
                self.export_json_report(reports[idx], output_file)
        except ValueError:
            self.console.print("[red]Invalid selection[/red]")

        Prompt.ask("\nPress Enter to continue")

    def view_owasp_reference(self):
        """View OWASP Top 10 reference"""
        self.console.print("\n[bold cyan]OWASP Top 10 2021 Reference[/bold cyan]\n")

        table = Table(box=box.ROUNDED, border_style="cyan")
        table.add_column("ID", style="cyan bold", width=12)
        table.add_column("Category", style="yellow", width=35)
        table.add_column("Severity", style="red", width=10)
        table.add_column("Modules", style="green")

        for owasp_id, data in OWASP_TOP_10.items():
            modules_str = f"{len(data['modules'])} modules" if data['modules'] else "N/A"
            table.add_row(owasp_id, data['name'], data['severity'], modules_str)

        self.console.print(table)
        Prompt.ask("\nPress Enter to continue")


def main():
    """Entry point"""
    comparator = OWASPComparator()

    # Check if run standalone or from TUI
    if len(sys.argv) > 1 and sys.argv[1] == "--standalone":
        comparator.interactive_menu()
    else:
        # Quick analysis mode
        reports = comparator.load_scan_reports()
        if reports:
            comparator.console.print("\n[bold cyan]Latest Scan Analysis:[/bold cyan]")
            comparator.generate_owasp_report(reports[-1])
        else:
            comparator.console.print("\n[yellow]No scan reports found[/yellow]")
            comparator.console.print("[cyan]Run scans first, then use this tool[/cyan]")


if __name__ == "__main__":
    main()
