"""
Improved main scanning engine using OOP principles and base classes.

This replaces the original scanner.py with a cleaner, more maintainable design.
"""

import logging
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Any, Optional

from .base_scanner import BaseScanner, ScannerType, ScanResult, AggressionLevel, ScannerFactory
from .improved_host_discovery import ImprovedHostDiscovery, PingType, PingResult
from .improved_port_scanner import ImprovedPortScanner, PortScanResult
from ..utils.config_parser import FarviscanConfig, ConfigManager
from ..utils.network_utils import NetworkUtils
from ..utils.output_formatter import ScanResults, HostResult, PortResult


class ComprehensiveScanResult(ScanResult):
    """Extended scan result for comprehensive scans."""

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.host_results: List[HostResult] = []
        self.scan_stats: Dict[str, Any] = {}
        self.scan_args: Dict[str, Any] = {}


class ImprovedFarviscanEngine:
    """
    Improved main scanning engine with proper OOP design.

    Orchestrates different scanner types using the factory pattern and
    provides centralized scan coordination.
    """

    def __init__(self, config: FarviscanConfig, args):
        """
        Initialize the improved scanning engine.

        Args:
            config: Configuration object
            args: Command line arguments
        """
        self.config = config
        self.args = args
        self.logger = logging.getLogger(__name__)

        # Initialize scanners using factory
        self.scanners = self._initialize_scanners()

        # Parse arguments into scan configuration
        self.scan_config = self._parse_scan_config(args)

        # Setup timing and performance settings
        self.timing_config = self._setup_timing_config(args.timing)

    def _initialize_scanners(self) -> Dict[ScannerType, BaseScanner]:
        """Initialize all required scanners."""
        scanners = {}

        try:
            # Host discovery scanner
            scanners[ScannerType.HOST_DISCOVERY] = ScannerFactory.create_scanner(
                ScannerType.HOST_DISCOVERY, self.config
            )

            # Port scanner
            scanners[ScannerType.PORT_SCANNER] = ScannerFactory.create_scanner(
                ScannerType.PORT_SCANNER, self.config
            )

            # Additional scanners would be initialized here
            # scanners[ScannerType.SERVICE_DETECTION] = ScannerFactory.create_scanner(...)

            self.logger.info(f"Initialized {len(scanners)} scanner types")

        except Exception as e:
            self.logger.error(f"Failed to initialize scanners: {e}")
            raise

        return scanners

    def _parse_scan_config(self, args) -> Dict[str, Any]:
        """Parse command line arguments into scan configuration."""
        return {
            'target': args.target,
            'ports': getattr(args, 'ports', 'common'),
            'timing': args.timing,
            'max_threads': args.max_threads,
            'timeout': args.timeout,
            'scan_types': {
                'ping_only': getattr(args, 'ping_scan', False),
                'syn_scan': getattr(args, 'syn_scan', False),
                'tcp_connect': getattr(args, 'tcp_connect', True),
                'udp_scan': getattr(args, 'udp_scan', False),
                'service_detection': getattr(args, 'service_version', False),
                'os_detection': getattr(args, 'os_detection', False),
            },
            'stealth_options': {
                'source_port': getattr(args, 'source_port', None),
                'randomize_hosts': getattr(args, 'randomize_hosts', False),
            }
        }

    def _setup_timing_config(self, timing_name: str) -> Dict[str, Any]:
        """Setup timing configuration based on timing template."""
        # Map string timing to aggression level
        timing_map = {
            'paranoid': AggressionLevel.PARANOID,
            'sneaky': AggressionLevel.SNEAKY,
            'polite': AggressionLevel.POLITE,
            'normal': AggressionLevel.NORMAL,
            'aggressive': AggressionLevel.AGGRESSIVE,
            'insane': AggressionLevel.INSANE
        }

        aggression = timing_map.get(timing_name, AggressionLevel.NORMAL)

        # Get timing profile from any scanner (they all have the same profiles)
        if self.scanners:
            first_scanner = next(iter(self.scanners.values()))
            profile = first_scanner.get_timing_profile(aggression)

            return {
                'aggression_level': aggression,
                'profile': profile,
                'ping_timeout': profile.ping_timeout,
                'connect_timeout': profile.connect_timeout,
                'max_threads': min(profile.max_threads, self.scan_config['max_threads']),
                'rate_limit': profile.rate_limit
            }

        # Fallback if no scanners available
        return {
            'aggression_level': aggression,
            'max_threads': self.scan_config['max_threads'],
            'rate_limit': 10.0
        }

    def scan(self, target: str) -> ScanResults:
        """
        Execute comprehensive scan of target.

        Args:
            target: Target specification (IP, CIDR, hostname)

        Returns:
            ScanResults: Complete scan results
        """
        start_time = datetime.now()
        self.logger.info(f"Starting comprehensive scan of {target}")

        # Validate target
        if not NetworkUtils.validate_target(target):
            self.logger.error(f"Invalid target: {target}")
            return self._create_error_result(target, start_time, "Invalid target specification")

        try:
            # Phase 1: Host Discovery
            live_hosts = self._execute_host_discovery(target)

            if not live_hosts:
                self.logger.warning("No live hosts found")
                return self._create_empty_result(target, start_time, live_hosts)

            # If ping-only scan, return after host discovery
            if self.scan_config['scan_types']['ping_only']:
                return self._create_ping_only_result(target, start_time, live_hosts)

            # Phase 2: Port Scanning
            scanned_hosts = self._execute_port_scanning(live_hosts)

            # Phase 3: Service Detection (if enabled)
            if self.scan_config['scan_types']['service_detection']:
                scanned_hosts = self._execute_service_detection(scanned_hosts)

            # Phase 4: OS Detection (if enabled)
            if self.scan_config['scan_types']['os_detection']:
                scanned_hosts = self._execute_os_detection(scanned_hosts)

            # Compile final results
            return self._create_final_result(target, start_time, scanned_hosts)

        except KeyboardInterrupt:
            self.logger.info("Scan interrupted by user")
            raise
        except Exception as e:
            self.logger.error(f"Scan failed: {e}")
            return self._create_error_result(target, start_time, str(e))

    def _execute_host_discovery(self, target: str) -> List[PingResult]:
        """Execute host discovery phase."""
        self.logger.info("Phase 1: Host Discovery")

        host_discovery = self.scanners.get(ScannerType.HOST_DISCOVERY)
        if not host_discovery:
            raise RuntimeError("Host discovery scanner not available")

        # Determine ping type
        ping_type = PingType.AUTO
        if self.scan_config['scan_types']['tcp_connect']:
            ping_type = PingType.TCP

        # Execute host discovery
        results = host_discovery.scan(
            target,
            ping_type=ping_type,
            aggression=self.timing_config['aggression_level'],
            max_workers=self.timing_config['max_threads']
        )

        # Filter for live hosts
        live_hosts = [r for r in results if r.success]
        self.logger.info(f"Host discovery completed: {len(live_hosts)} live hosts found")

        return live_hosts

    def _execute_port_scanning(self, ping_results: List[PingResult]) -> List[HostResult]:
        """Execute port scanning phase."""
        self.logger.info("Phase 2: Port Scanning")

        port_scanner = self.scanners.get(ScannerType.PORT_SCANNER)
        if not port_scanner:
            self.logger.warning("Port scanner not available, skipping port scan")
            return self._convert_ping_results_to_host_results(ping_results)

        # Get port configuration
        config_manager = ConfigManager()
        ports = config_manager.get_port_list(self.scan_config['ports'])
        self.logger.info(f"Scanning {len(ports)} ports per host")

        # Determine scan type
        scan_type = 'tcp_connect'
        if self.scan_config['scan_types']['syn_scan']:
            scan_type = 'syn'

        # Convert ping results to host results and scan ports
        host_results = []

        for ping_result in ping_results:
            if not ping_result.success:
                continue

            # Convert to host result
            host_result = HostResult(
                ip=ping_result.target,
                hostname=ping_result.hostname,
                status='up',
                ping_time=ping_result.response_time,
                ports=[],
                scan_time=datetime.fromtimestamp(ping_result.timestamp)
            )

            try:
                # Scan ports on this host
                port_results = port_scanner.scan(
                    ping_result.target,
                    ports=ports,
                    scan_type=scan_type,
                    aggression=self.timing_config['aggression_level'],
                    max_workers=self.timing_config['max_threads']
                )

                # Convert port results to PortResult objects for host
                for port_result in port_results:
                    if port_result.state == 'open':
                        port_obj = PortResult(
                            port=port_result.port,
                            protocol=port_result.protocol,
                            state=port_result.state,
                            service=port_result.service,
                            banner=port_result.banner
                        )
                        host_result.ports.append(port_obj)

                self.logger.info(f"Port scan completed for {ping_result.target}: "
                               f"{len(host_result.ports)} open ports found")

            except Exception as e:
                self.logger.error(f"Port scanning failed for {ping_result.target}: {e}")

            host_results.append(host_result)

        total_open_ports = sum(len(host.ports) for host in host_results)
        self.logger.info(f"Port scanning completed: {total_open_ports} total open ports found")

        return host_results

    def _execute_service_detection(self, hosts: List[HostResult]) -> List[HostResult]:
        """Execute service detection phase (placeholder)."""
        self.logger.info("Phase 3: Service Detection")
        # This would use a service detection scanner
        # For now, just return hosts unchanged
        return hosts

    def _execute_os_detection(self, hosts: List[HostResult]) -> List[HostResult]:
        """Execute OS detection phase (placeholder)."""
        self.logger.info("Phase 4: OS Detection")
        # This would use an OS detection scanner
        # For now, just return hosts unchanged
        return hosts

    def _convert_ping_results_to_host_results(self, ping_results: List[PingResult]) -> List[HostResult]:
        """Convert ping results to host results."""
        host_results = []

        for ping_result in ping_results:
            host_result = HostResult(
                ip=ping_result.target,
                hostname=ping_result.hostname,
                status='up' if ping_result.success else 'down',
                ping_time=ping_result.response_time,
                ports=[],  # Will be populated by port scanning
                scan_time=datetime.fromtimestamp(ping_result.timestamp)
            )
            host_results.append(host_result)

        return host_results

    def _create_ping_only_result(self, target: str, start_time: datetime,
                                ping_results: List[PingResult]) -> ScanResults:
        """Create results for ping-only scan."""
        host_results = self._convert_ping_results_to_host_results(ping_results)

        return ScanResults(
            target=target,
            start_time=start_time,
            end_time=datetime.now(),
            total_hosts=len(host_results),
            hosts_up=len([h for h in host_results if h.status == 'up']),
            hosts_scanned=host_results,
            scan_stats=self._collect_scan_stats(),
            scan_args=self.scan_config
        )

    def _create_final_result(self, target: str, start_time: datetime,
                           hosts: List[HostResult]) -> ScanResults:
        """Create final comprehensive scan results."""
        return ScanResults(
            target=target,
            start_time=start_time,
            end_time=datetime.now(),
            total_hosts=len(hosts),
            hosts_up=len([h for h in hosts if h.status == 'up']),
            hosts_scanned=hosts,
            scan_stats=self._collect_scan_stats(),
            scan_args=self.scan_config
        )

    def _create_empty_result(self, target: str, start_time: datetime,
                           ping_results: List[PingResult]) -> ScanResults:
        """Create empty result when no hosts found."""
        return ScanResults(
            target=target,
            start_time=start_time,
            end_time=datetime.now(),
            total_hosts=len(ping_results),
            hosts_up=0,
            hosts_scanned=[],
            scan_stats=self._collect_scan_stats(),
            scan_args=self.scan_config
        )

    def _create_error_result(self, target: str, start_time: datetime, error: str) -> ScanResults:
        """Create error result."""
        return ScanResults(
            target=target,
            start_time=start_time,
            end_time=datetime.now(),
            total_hosts=0,
            hosts_up=0,
            hosts_scanned=[],
            scan_stats={'error': error},
            scan_args=self.scan_config
        )

    def _collect_scan_stats(self) -> Dict[str, Any]:
        """Collect statistics from all scanners."""
        stats = {}

        for scanner_type, scanner in self.scanners.items():
            scanner_stats = scanner.get_stats()
            stats[scanner_type.value] = scanner_stats

        return stats

    def get_scanner_statistics(self) -> Dict[str, Dict[str, Any]]:
        """Get detailed statistics from all scanners."""
        return {
            scanner_type.value: scanner.get_stats()
            for scanner_type, scanner in self.scanners.items()
        }

    def reset_scanner_statistics(self):
        """Reset statistics for all scanners."""
        for scanner in self.scanners.values():
            scanner.reset_stats()

    def validate_configuration(self) -> List[str]:
        """Validate scan configuration and return any issues."""
        issues = []

        # Check target
        if not self.scan_config['target']:
            issues.append("No target specified")
        elif not NetworkUtils.validate_target(self.scan_config['target']):
            issues.append(f"Invalid target: {self.scan_config['target']}")

        # Check thread limits
        if self.scan_config['max_threads'] < 1:
            issues.append("Max threads must be at least 1")
        elif self.scan_config['max_threads'] > 1000:
            issues.append("Max threads should not exceed 1000")

        # Check timeout
        if self.scan_config['timeout'] <= 0:
            issues.append("Timeout must be positive")

        # Warn about aggressive settings
        if (self.timing_config['aggression_level'] == AggressionLevel.INSANE and
            not self.scan_config['scan_types']['ping_only']):
            issues.append("WARNING: Insane timing may overwhelm targets")

        return issues


# Alias for backward compatibility
FarviscanEngine = ImprovedFarviscanEngine