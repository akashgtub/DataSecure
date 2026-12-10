"""CLI formatting utilities for terminal output."""

import sys
from typing import List
from datasecure.core.models import Finding, ScanResult, Severity

# Standard ANSI escape codes for cross-platform color formatting
RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[91m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
CYAN = "\033[96m"
GREEN = "\033[92m"
MAGENTA = "\033[95m"
GRAY = "\033[90m"

SEVERITY_COLORS = {
    Severity.CRITICAL: f"{BOLD}{MAGENTA}",
    Severity.HIGH: f"{BOLD}{RED}",
    Severity.MEDIUM: f"{YELLOW}",
    Severity.LOW: f"{BLUE}",
    Severity.INFO: f"{CYAN}",
}


def print_banner() -> None:
    """Print the DataSecure CLI banner."""
    banner = f"""{BOLD}{CYAN}
  ____        _        ____                              
 |  _ \\  __ _| |_ __ _/ ___|  ___  ___ _   _ _ __ ___    
 | | | |/ _` | __/ _` \\___ \\ / _ \\/ __| | | | '__/ _ \\   
 | |_| | (_| | || (_| |___) |  __/ (__| |_| | | |  __/   
 |____/ \\__,_|\\__\\__,_|____/ \\___|\\___|\\__,_|_|  \\___|   
{RESET}{GRAY} AI Security Scanning Tool - Standalone Security Extension{RESET}
"""
    print(banner)


def format_finding(finding: Finding, use_color: bool = True) -> str:
    """Format a single finding for console or plain-text display."""
    reset = RESET if use_color else ""
    bold = BOLD if use_color else ""
    yellow = YELLOW if use_color else ""
    cyan = CYAN if use_color else ""
    green = GREEN if use_color else ""
    gray = GRAY if use_color else ""
    sev_color = SEVERITY_COLORS.get(finding.severity, "") if use_color else ""

    badge = f"{sev_color}[{finding.severity.value}]{reset}"
    heuristic_tag = f" {yellow}(HEURISTIC){reset}" if finding.is_heuristic else ""
    loc = f"{finding.file_path}"
    if finding.line_number is not None:
        loc += f":{finding.line_number}"

    lines = [
        f"{badge} {bold}{finding.name}{reset}{heuristic_tag} [{gray}{finding.id}{reset}]",
        f"  Location:    {cyan}{loc}{reset}",
        f"  Category:    {finding.category}",
        f"  Explanation: {finding.explanation}",
    ]
    if finding.evidence:
        lines.append(f"  Evidence:    {gray}{finding.evidence}{reset}")
    lines.append(f"  Remediation: {green}{finding.remediation}{reset}")
    return "\n".join(lines)


def format_summary(result: ScanResult, use_color: bool = True) -> str:
    """Format scan summary including full severity breakdown."""
    s = result.summary
    reset = RESET if use_color else ""
    bold = BOLD if use_color else ""
    magenta = MAGENTA if use_color else ""
    red = RED if use_color else ""
    yellow = YELLOW if use_color else ""
    blue = BLUE if use_color else ""
    cyan = CYAN if use_color else ""

    lines = [
        "",
        "=" * 60,
        f"{bold}SCAN SUMMARY{reset}",
        "=" * 60,
        f"Target:             {result.project_path}",
        f"Scanned files:      {s.scanned_targets}",
        f"Duration:           {s.scan_duration_seconds:.2f}s",
        "-" * 60,
        (
            f"Findings ({s.total_findings}): "
            f"{magenta}{s.critical_count} Critical{reset} | "
            f"{red}{s.high_count} High{reset} | "
            f"{yellow}{s.medium_count} Medium{reset} | "
            f"{blue}{s.low_count} Low{reset} | "
            f"{cyan}{s.info_count} Info{reset}"
        ),
        "=" * 60,
        "",
    ]
    return "\n".join(lines)


def print_summary(result: ScanResult) -> None:
    """Print formatted scan summary."""
    print(format_summary(result, use_color=True))

