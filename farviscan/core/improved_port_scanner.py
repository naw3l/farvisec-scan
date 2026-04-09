"""
Improved port scanner with OOP design and timing control.

Integrates with the base scanner architecture for consistent behavior.
"""

import socket
import time
import logging
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass

from .base_scanner import BaseScanner, ScannerType, ScanResult, ConcurrentScanner, AggressionLevel, TimingProfile
from ..utils.config_parser import FarviscanConfig, ConfigManager


@dataclass
class PortScanResult(ScanResult):
    """Result for individual port scan."""
    port: int = 0
    protocol: str = 'tcp'
    state: str = 'unknown'  # 'open', 'closed', 'filtered'
    service: Optional[str] = None
    banner: Optional[str] = None

    def __post_init__(self):
        super().__post_init__()


class ImprovedPortScanner(ConcurrentScanner):
    """Improved port scanner with timing control and OOP design."""

    def __init__(self, config: FarviscanConfig):
        """Initialize port scanner."""
        super().__init__(config, ScannerType.PORT_SCANNER)

        # Load common service mappings
        self.common_services = {
            21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
            80: 'http', 110: 'pop3', 143: 'imap', 443: 'https', 993: 'imaps',
            995: 'pop3s', 1433: 'mssql', 3306: 'mysql', 3389: 'rdp',
            5432: 'postgresql', 5900: 'vnc'
        }

    def scan(self, target: str, **kwargs) -> List[PortScanResult]:
        """
        Scan ports on target host.

        Args:
            target: Target host IP
            **kwargs: Scan options

        Returns:
            List[PortScanResult]: Port scan results
        """
        # Extract parameters
        ports = kwargs.get('ports', [80, 443, 22])
        scan_type = kwargs.get('scan_type', 'tcp_connect')
        aggression = kwargs.get('aggression', AggressionLevel.NORMAL)
        max_workers = kwargs.get('max_workers', None)

        # Get timing profile
        timing_profile = self.get_timing_profile(aggression)

        # Setup rate limiter
        self.setup_rate_limiter(timing_profile)

        # Determine max workers
        if max_workers is None:
            max_workers = min(timing_profile.max_threads, len(ports))

        self.logger.info(f"Scanning {len(ports)} ports on {target} "
                        f"(timing={timing_profile.name}, workers={max_workers})")

        # Perform concurrent port scanning
        return self.scan_concurrent(
            [f"{target}:{port}" for port in ports],
            max_workers,
            self._scan_single_port,
            scan_type=scan_type,
            timing_profile=timing_profile
        )

    def _scan_single_port(self, target_port: str, scan_type: str,
                         timing_profile: TimingProfile) -> PortScanResult:
        """Scan a single port."""
        try:
            host, port_str = target_port.split(':')
            port = int(port_str)
        except ValueError:
            return PortScanResult(
                target=target_port,
                scanner_type=ScannerType.PORT_SCANNER,
                timestamp=time.time(),
                success=False,
                error_message="Invalid target format",
                port=0,
                state='error'
            )

        self.log_scan_start(target_port, scan_type=scan_type)

        try:
            # Choose scanning method
            if scan_type == 'tcp_connect':
                is_open = self._tcp_connect_scan(host, port, timing_profile.connect_timeout)
            elif scan_type == 'syn':
                is_open = self._syn_scan(host, port, timing_profile.connect_timeout)
            else:
                is_open = self._tcp_connect_scan(host, port, timing_profile.connect_timeout)

            # Create result
            result = PortScanResult(
                target=target_port,
                scanner_type=ScannerType.PORT_SCANNER,
                timestamp=time.time(),
                success=is_open,
                port=port,
                protocol='tcp',
                state='open' if is_open else 'closed',
                service=self.common_services.get(port, 'unknown') if is_open else None
            )

            # Grab banner if port is open
            if is_open and timing_profile.name not in ['paranoid', 'sneaky']:
                result.banner = self._grab_banner(host, port, timeout=1.0)

            self.log_scan_result(result)
            return result

        except Exception as e:
            error_result = PortScanResult(
                target=target_port,
                scanner_type=ScannerType.PORT_SCANNER,
                timestamp=time.time(),
                success=False,
                error_message=str(e),
                port=port,
                state='error'
            )
            self.log_scan_result(error_result)
            return error_result

    def _tcp_connect_scan(self, host: str, port: int, timeout: float) -> bool:
        """
        TCP connect scan - full three-way handshake.

        Args:
            host: Target host
            port: Target port
            timeout: Connection timeout

        Returns:
            bool: True if port is open
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)

            # Set socket options for performance
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.config.socket_buffer_size)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, self.config.socket_buffer_size)
            except (OSError, AttributeError):
                # Ignore if socket options aren't available
                pass

            # Attempt connection
            result = sock.connect_ex((host, port))
            sock.close()

            return result == 0

        except Exception as e:
            self.logger.debug(f"TCP connect scan failed for {host}:{port}: {e}")
            return False

    def _syn_scan(self, host: str, port: int, timeout: float) -> bool:
        """
        TCP SYN scan using raw sockets (requires privileges).

        Args:
            host: Target host
            port: Target port
            timeout: Response timeout

        Returns:
            bool: True if port is open
        """
        try:
            # This would require raw socket implementation
            # For now, fall back to TCP connect scan
            self.logger.debug(f"SYN scan not implemented, using TCP connect for {host}:{port}")
            return self._tcp_connect_scan(host, port, timeout)

        except Exception as e:
            self.logger.debug(f"SYN scan failed for {host}:{port}: {e}")
            return False

    def _grab_banner(self, host: str, port: int, timeout: float = 2.0) -> Optional[str]:
        """
        Grab banner from an open port.

        Args:
            host: Target host
            port: Target port
            timeout: Read timeout

        Returns:
            Optional[str]: Banner text if available
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))

            # Send appropriate probe for the port
            probe = self._get_port_probe(port)
            if probe:
                sock.send(probe)

            # Try to receive banner
            try:
                banner = sock.recv(512).decode('utf-8', errors='ignore').strip()
                sock.close()
                return banner if banner else None
            except socket.timeout:
                sock.close()
                return None

        except Exception as e:
            self.logger.debug(f"Banner grab failed for {host}:{port}: {e}")
            return None

    def _get_port_probe(self, port: int) -> Optional[bytes]:
        """Get appropriate probe for specific port."""
        probes = {
            21: b'\r\n',  # FTP
            22: b'\r\n',  # SSH
            25: b'EHLO farviscan\r\n',  # SMTP
            80: b'GET / HTTP/1.0\r\n\r\n',  # HTTP
            110: b'\r\n',  # POP3
            143: b'A001 CAPABILITY\r\n',  # IMAP
            443: b'GET / HTTP/1.0\r\n\r\n',  # HTTPS
        }
        return probes.get(port, b'\r\n')

    def scan_host_ports(self, host: str, ports: List[int],
                       scan_type: str = 'tcp_connect',
                       aggression: AggressionLevel = AggressionLevel.NORMAL) -> List[PortScanResult]:
        """
        Convenience method to scan multiple ports on a single host.

        Args:
            host: Target host
            ports: List of ports to scan
            scan_type: Type of scan to perform
            aggression: Timing aggressiveness

        Returns:
            List[PortScanResult]: Scan results
        """
        return self.scan(
            host,
            ports=ports,
            scan_type=scan_type,
            aggression=aggression
        )

    def get_open_ports(self, results: List[PortScanResult]) -> List[PortScanResult]:
        """Filter results to only open ports."""
        return [r for r in results if r.state == 'open']

    def get_port_summary(self, results: List[PortScanResult]) -> Dict[str, int]:
        """Get summary statistics of port scan results."""
        summary = {
            'total_ports': len(results),
            'open_ports': 0,
            'closed_ports': 0,
            'filtered_ports': 0,
            'error_ports': 0
        }

        for result in results:
            if result.state == 'open':
                summary['open_ports'] += 1
            elif result.state == 'closed':
                summary['closed_ports'] += 1
            elif result.state == 'filtered':
                summary['filtered_ports'] += 1
            else:
                summary['error_ports'] += 1

        return summary


# Register the scanner with the factory
from .base_scanner import ScannerFactory
ScannerFactory.register_scanner(ScannerType.PORT_SCANNER, ImprovedPortScanner)