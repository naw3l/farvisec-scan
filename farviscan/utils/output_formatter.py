"""
Output formatting and display utilities for Farviscan.

Handles formatting scan results in various output formats including console,
JSON, CSV, and XML formats.
"""

import json
import csv
import logging
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional, TextIO
from dataclasses import dataclass, asdict
from xml.dom import minidom


logger = logging.getLogger(__name__)


@dataclass
class PortResult:
    """Represents a single port scan result."""
    port: int
    protocol: str
    state: str
    service: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None


@dataclass
class HostResult:
    """Represents scan results for a single host."""
    ip: str
    hostname: Optional[str] = None
    status: str = "unknown"
    ping_time: Optional[float] = None
    ports: List[PortResult] = None
    os_info: Optional[Dict[str, str]] = None
    scan_time: Optional[datetime] = None

    def __post_init__(self):
        if self.ports is None:
            self.ports = []
        if self.scan_time is None:
            self.scan_time = datetime.now()


@dataclass
class ScanResults:
    """Complete scan results container."""
    target: str
    start_time: datetime
    end_time: Optional[datetime] = None
    total_hosts: int = 0
    hosts_up: int = 0
    hosts_scanned: List[HostResult] = None
    scan_stats: Optional[Dict[str, Any]] = None
    scan_args: Optional[Dict[str, Any]] = None

    def __post_init__(self):
        if self.hosts_scanned is None:
            self.hosts_scanned = []
        if self.end_time is None:
            self.end_time = datetime.now()


class OutputFormatter:
    """Handles formatting and output of scan results."""

    def __init__(self, output_format: str = "console"):
        """
        Initialize output formatter.

        Args:
            output_format: Output format ('console', 'json', 'csv', 'xml')
        """
        self.format = output_format.lower()
        self.logger = logging.getLogger(__name__)

        # Color codes for console output
        self.colors = {
            'red': '\033[91m',
            'green': '\033[92m',
            'yellow': '\033[93m',
            'blue': '\033[94m',
            'magenta': '\033[95m',
            'cyan': '\033[96m',
            'white': '\033[97m',
            'bold': '\033[1m',
            'underline': '\033[4m',
            'reset': '\033[0m'
        }

    def display_results(self, results: ScanResults) -> None:
        """
        Display results to console.

        Args:
            results: Scan results to display
        """
        if self.format == "console":
            self._display_console(results)
        elif self.format == "json":
            self._display_json(results)
        elif self.format == "csv":
            self._display_csv(results)
        elif self.format == "xml":
            self._display_xml(results)
        else:
            self.logger.error(f"Unsupported output format: {self.format}")

    def save_to_file(self, results: ScanResults, filename: str) -> bool:
        """
        Save results to file.

        Args:
            results: Scan results to save
            filename: Output filename

        Returns:
            bool: True if save successful
        """
        try:
            path = Path(filename)
            path.parent.mkdir(parents=True, exist_ok=True)

            with open(path, 'w', encoding='utf-8') as f:
                if self.format == "json":
                    self._write_json(results, f)
                elif self.format == "csv":
                    self._write_csv(results, f)
                elif self.format == "xml":
                    self._write_xml(results, f)
                else:
                    self._write_console(results, f)

            self.logger.info(f"Results saved to {filename}")
            return True

        except Exception as e:
            self.logger.error(f"Failed to save results to {filename}: {e}")
            return False

    def _display_console(self, results: ScanResults) -> None:
        """Display results in console format."""
        print(self._format_console_header(results))
        print()

        for host in results.hosts_scanned:
            self._print_host_result(host)

        print()
        print(self._format_console_summary(results))

    def _display_json(self, results: ScanResults) -> None:
        """Display results in JSON format."""
        print(json.dumps(self._results_to_dict(results), indent=2, default=str))

    def _display_csv(self, results: ScanResults) -> None:
        """Display results in CSV format."""
        import io
        output = io.StringIO()
        self._write_csv(results, output)
        print(output.getvalue())

    def _display_xml(self, results: ScanResults) -> None:
        """Display results in XML format."""
        import io
        output = io.StringIO()
        self._write_xml(results, output)
        print(output.getvalue())

    def _format_console_header(self, results: ScanResults) -> str:
        """Format console header."""
        duration = (results.end_time - results.start_time).total_seconds()
        header = f"{self.colors['bold']}Farviscan Network Scanner Results{self.colors['reset']}\n"
        header += f"{self.colors['cyan']}{'=' * 50}{self.colors['reset']}\n"
        header += f"Target: {self.colors['yellow']}{results.target}{self.colors['reset']}\n"
        header += f"Start Time: {results.start_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        header += f"Duration: {duration:.2f} seconds\n"
        header += f"Hosts Up: {self.colors['green']}{results.hosts_up}{self.colors['reset']} / {results.total_hosts}"
        return header

    def _print_host_result(self, host: HostResult) -> None:
        """Print individual host result."""
        status_color = self.colors['green'] if host.status == 'up' else self.colors['red']
        print(f"\n{self.colors['bold']}{host.ip}{self.colors['reset']}", end="")

        if host.hostname:
            print(f" ({host.hostname})", end="")

        print(f" - {status_color}{host.status.upper()}{self.colors['reset']}", end="")

        if host.ping_time is not None:
            print(f" ({host.ping_time:.2f}ms)")
        else:
            print()

        if host.ports:
            print(f"  {self.colors['underline']}Open Ports:{self.colors['reset']}")
            for port in host.ports:
                if port.state == 'open':
                    port_color = self.colors['green']
                elif port.state == 'closed':
                    port_color = self.colors['red']
                else:
                    port_color = self.colors['yellow']

                service_info = f"/{port.service}" if port.service else ""
                version_info = f" ({port.version})" if port.version else ""

                print(f"    {port_color}{port.port}/{port.protocol}{self.colors['reset']}"
                      f"{service_info}{version_info}")

                if port.banner and len(port.banner.strip()) > 0:
                    banner_lines = port.banner.strip().split('\n')
                    for line in banner_lines[:3]:  # Limit banner output
                        print(f"      {self.colors['cyan']}| {line.strip()}{self.colors['reset']}")

        if host.os_info:
            print(f"  {self.colors['underline']}OS Detection:{self.colors['reset']}")
            for key, value in host.os_info.items():
                print(f"    {key}: {value}")

    def _format_console_summary(self, results: ScanResults) -> str:
        """Format console summary."""
        summary = f"{self.colors['cyan']}{'=' * 50}{self.colors['reset']}\n"
        summary += f"{self.colors['bold']}Scan Summary{self.colors['reset']}\n"

        total_ports = sum(len([p for p in host.ports if p.state == 'open'])
                         for host in results.hosts_scanned)

        summary += f"Total Hosts Scanned: {results.total_hosts}\n"
        summary += f"Hosts Up: {self.colors['green']}{results.hosts_up}{self.colors['reset']}\n"
        summary += f"Open Ports Found: {self.colors['green']}{total_ports}{self.colors['reset']}\n"

        if results.scan_stats:
            summary += f"Scan Statistics:\n"
            for key, value in results.scan_stats.items():
                summary += f"  {key}: {value}\n"

        return summary

    def _write_json(self, results: ScanResults, file: TextIO) -> None:
        """Write results in JSON format."""
        json.dump(self._results_to_dict(results), file, indent=2, default=str)

    def _write_csv(self, results: ScanResults, file: TextIO) -> None:
        """Write results in CSV format."""
        writer = csv.writer(file)

        # Write header
        writer.writerow([
            'IP', 'Hostname', 'Status', 'Ping_Time_ms', 'Port', 'Protocol',
            'Port_State', 'Service', 'Version', 'Banner'
        ])

        # Write host data
        for host in results.hosts_scanned:
            base_row = [
                host.ip,
                host.hostname or '',
                host.status,
                host.ping_time or ''
            ]

            if host.ports:
                for port in host.ports:
                    row = base_row + [
                        port.port,
                        port.protocol,
                        port.state,
                        port.service or '',
                        port.version or '',
                        (port.banner or '').replace('\n', ' ').replace('\r', '')
                    ]
                    writer.writerow(row)
            else:
                # Host with no ports
                writer.writerow(base_row + ['', '', '', '', '', ''])

    def _write_xml(self, results: ScanResults, file: TextIO) -> None:
        """Write results in XML format."""
        root = ET.Element('farviscan_results')

        # Scan info
        scan_info = ET.SubElement(root, 'scan_info')
        ET.SubElement(scan_info, 'target').text = results.target
        ET.SubElement(scan_info, 'start_time').text = results.start_time.isoformat()
        ET.SubElement(scan_info, 'end_time').text = results.end_time.isoformat()
        ET.SubElement(scan_info, 'total_hosts').text = str(results.total_hosts)
        ET.SubElement(scan_info, 'hosts_up').text = str(results.hosts_up)

        # Hosts
        hosts_element = ET.SubElement(root, 'hosts')

        for host in results.hosts_scanned:
            host_element = ET.SubElement(hosts_element, 'host')
            host_element.set('ip', host.ip)
            host_element.set('status', host.status)

            if host.hostname:
                ET.SubElement(host_element, 'hostname').text = host.hostname

            if host.ping_time is not None:
                ET.SubElement(host_element, 'ping_time').text = str(host.ping_time)

            if host.ports:
                ports_element = ET.SubElement(host_element, 'ports')
                for port in host.ports:
                    port_element = ET.SubElement(ports_element, 'port')
                    port_element.set('number', str(port.port))
                    port_element.set('protocol', port.protocol)
                    port_element.set('state', port.state)

                    if port.service:
                        ET.SubElement(port_element, 'service').text = port.service
                    if port.version:
                        ET.SubElement(port_element, 'version').text = port.version
                    if port.banner:
                        ET.SubElement(port_element, 'banner').text = port.banner

            if host.os_info:
                os_element = ET.SubElement(host_element, 'os_info')
                for key, value in host.os_info.items():
                    info_element = ET.SubElement(os_element, 'info')
                    info_element.set('type', key)
                    info_element.text = str(value)

        # Pretty print XML
        rough_string = ET.tostring(root, 'unicode')
        reparsed = minidom.parseString(rough_string)
        file.write(reparsed.toprettyxml(indent="  "))

    def _write_console(self, results: ScanResults, file: TextIO) -> None:
        """Write console-style output to file (without colors)."""
        # Save current colors and disable them
        original_colors = self.colors.copy()
        for key in self.colors:
            self.colors[key] = ''

        try:
            import io
            from contextlib import redirect_stdout

            temp_output = io.StringIO()
            with redirect_stdout(temp_output):
                self._display_console(results)

            file.write(temp_output.getvalue())

        finally:
            # Restore colors
            self.colors = original_colors

    def _results_to_dict(self, results: ScanResults) -> Dict[str, Any]:
        """Convert scan results to dictionary for JSON serialization."""
        return {
            'scan_info': {
                'target': results.target,
                'start_time': results.start_time.isoformat(),
                'end_time': results.end_time.isoformat(),
                'total_hosts': results.total_hosts,
                'hosts_up': results.hosts_up,
                'scan_args': results.scan_args,
                'scan_stats': results.scan_stats
            },
            'hosts': [
                {
                    'ip': host.ip,
                    'hostname': host.hostname,
                    'status': host.status,
                    'ping_time': host.ping_time,
                    'scan_time': host.scan_time.isoformat() if host.scan_time else None,
                    'ports': [
                        {
                            'port': port.port,
                            'protocol': port.protocol,
                            'state': port.state,
                            'service': port.service,
                            'version': port.version,
                            'banner': port.banner
                        }
                        for port in host.ports
                    ],
                    'os_info': host.os_info
                }
                for host in results.hosts_scanned
            ]
        }

    @staticmethod
    def create_empty_results(target: str) -> ScanResults:
        """Create empty scan results structure."""
        return ScanResults(
            target=target,
            start_time=datetime.now(),
            total_hosts=0,
            hosts_up=0,
            hosts_scanned=[],
            scan_stats={},
            scan_args={}
        )