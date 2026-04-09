"""
Main scanning engine for Farviscan.

Orchestrates host discovery, port scanning, and service detection operations.
"""

import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List, Dict, Any, Optional

from ..utils.config_parser import FarviscanConfig
from ..utils.network_utils import NetworkUtils, expand_target
from ..utils.output_formatter import ScanResults, HostResult, PortResult
from .host_discovery import HostDiscovery
from .port_scanner import PortScanner
from .service_detection import ServiceDetection


class ScanStats:
    """Thread-safe scan statistics collector."""

    def __init__(self):
        self.lock = threading.Lock()
        self.hosts_scanned = 0
        self.hosts_up = 0
        self.ports_scanned = 0
        self.ports_open = 0
        self.start_time = datetime.now()
        self.bytes_sent = 0
        self.bytes_received = 0

    def increment_hosts_scanned(self):
        with self.lock:
            self.hosts_scanned += 1

    def increment_hosts_up(self):
        with self.lock:
            self.hosts_up += 1

    def add_ports_scanned(self, count: int):
        with self.lock:
            self.ports_scanned += count

    def increment_ports_open(self):
        with self.lock:
            self.ports_open += 1

    def add_bytes_sent(self, bytes_count: int):
        with self.lock:
            self.bytes_sent += bytes_count

    def add_bytes_received(self, bytes_count: int):
        with self.lock:
            self.bytes_received += bytes_count

    def get_stats(self) -> Dict[str, Any]:
        with self.lock:
            elapsed = (datetime.now() - self.start_time).total_seconds()
            return {
                'hosts_scanned': self.hosts_scanned,
                'hosts_up': self.hosts_up,
                'ports_scanned': self.ports_scanned,
                'ports_open': self.ports_open,
                'bytes_sent': self.bytes_sent,
                'bytes_received': self.bytes_received,
                'scan_duration_seconds': elapsed,
                'hosts_per_second': self.hosts_scanned / max(elapsed, 1),
                'ports_per_second': self.ports_scanned / max(elapsed, 1)
            }


class FarviscanEngine:
    """Main scanning engine that coordinates all scanning operations."""

    def __init__(self, config: FarviscanConfig, args):
        """
        Initialize the scanning engine.

        Args:
            config: Configuration object
            args: Command line arguments
        """
        self.config = config
        self.args = args
        self.logger = logging.getLogger(__name__)
        self.stats = ScanStats()

        # Initialize scanning modules
        self.host_discovery = HostDiscovery(config)
        self.port_scanner = PortScanner(config)
        self.service_detection = ServiceDetection(config)

        # Parse timing template
        self.timing_config = self._parse_timing_template(args.timing)

        # Prepare scan arguments for results
        self.scan_args = {
            'target': args.target,
            'ports': args.ports,
            'timing': args.timing,
            'max_threads': args.max_threads,
            'timeout': args.timeout,
            'syn_scan': getattr(args, 'syn_scan', False),
            'tcp_connect': getattr(args, 'tcp_connect', True),
            'udp_scan': getattr(args, 'udp_scan', False),
            'ping_scan': getattr(args, 'ping_scan', False),
            'service_version': getattr(args, 'service_version', False),
            'os_detection': getattr(args, 'os_detection', False)
        }

    def scan(self, target: str) -> ScanResults:
        """
        Execute complete scan of target.

        Args:
            target: Target specification (IP, CIDR, hostname)

        Returns:
            ScanResults: Complete scan results
        """
        start_time = datetime.now()
        self.logger.info(f"Starting scan of {target}")

        # Expand target into individual hosts
        target_hosts = expand_target(target)
        total_hosts = len(target_hosts)

        if total_hosts == 0:
            self.logger.error(f"No valid targets found for {target}")
            return ScanResults(
                target=target,
                start_time=start_time,
                end_time=datetime.now(),
                total_hosts=0,
                hosts_up=0,
                hosts_scanned=[],
                scan_stats=self.stats.get_stats(),
                scan_args=self.scan_args
            )

        self.logger.info(f"Expanded to {total_hosts} hosts")

        # Randomize host order if requested
        if getattr(self.args, 'randomize_hosts', False):
            import random
            random.shuffle(target_hosts)
            self.logger.info("Randomized host scan order")

        # Phase 1: Host Discovery
        if not getattr(self.args, 'ping_scan', False):
            live_hosts = self._discover_hosts(target_hosts)
        else:
            # Ping scan only - no port scanning
            live_hosts = self._discover_hosts(target_hosts)
            results = ScanResults(
                target=target,
                start_time=start_time,
                end_time=datetime.now(),
                total_hosts=total_hosts,
                hosts_up=len(live_hosts),
                hosts_scanned=live_hosts,
                scan_stats=self.stats.get_stats(),
                scan_args=self.scan_args
            )
            self._log_scan_completion(results)
            return results

        if not live_hosts:
            self.logger.warning("No live hosts found")
            return ScanResults(
                target=target,
                start_time=start_time,
                end_time=datetime.now(),
                total_hosts=total_hosts,
                hosts_up=0,
                hosts_scanned=[],
                scan_stats=self.stats.get_stats(),
                scan_args=self.scan_args
            )

        self.logger.info(f"Found {len(live_hosts)} live hosts")

        # Phase 2: Port Scanning
        scanned_hosts = self._scan_ports(live_hosts)

        # Phase 3: Service Detection (if enabled)
        if getattr(self.args, 'service_version', False):
            scanned_hosts = self._detect_services(scanned_hosts)

        # Phase 4: OS Detection (if enabled)
        if getattr(self.args, 'os_detection', False):
            scanned_hosts = self._detect_os(scanned_hosts)

        # Compile final results
        end_time = datetime.now()
        results = ScanResults(
            target=target,
            start_time=start_time,
            end_time=end_time,
            total_hosts=total_hosts,
            hosts_up=len([h for h in scanned_hosts if h.status == 'up']),
            hosts_scanned=scanned_hosts,
            scan_stats=self.stats.get_stats(),
            scan_args=self.scan_args
        )

        self._log_scan_completion(results)
        return results

    def _discover_hosts(self, targets: List[str]) -> List[HostResult]:
        """
        Discover live hosts from target list.

        Args:
            targets: List of IP addresses to check

        Returns:
            List[HostResult]: List of responding hosts
        """
        self.logger.info(f"Starting host discovery for {len(targets)} targets")
        live_hosts = []

        # Determine discovery method
        discovery_threads = min(self.args.max_threads, len(targets))

        with ThreadPoolExecutor(max_workers=discovery_threads) as executor:
            # Submit discovery tasks
            future_to_ip = {
                executor.submit(self._discover_single_host, ip): ip
                for ip in targets
            }

            # Apply timing delays between submissions
            if self.timing_config['host_discovery_delay'] > 0:
                time.sleep(self.timing_config['host_discovery_delay'])

            # Collect results
            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                try:
                    host_result = future.result()
                    if host_result and host_result.status == 'up':
                        live_hosts.append(host_result)
                        self.stats.increment_hosts_up()

                    self.stats.increment_hosts_scanned()

                    # Progress logging
                    if self.stats.hosts_scanned % 50 == 0:
                        self.logger.info(f"Host discovery progress: {self.stats.hosts_scanned}/{len(targets)}")

                except Exception as e:
                    self.logger.debug(f"Host discovery failed for {ip}: {e}")

        self.logger.info(f"Host discovery completed: {len(live_hosts)} live hosts found")
        return live_hosts

    def _discover_single_host(self, ip: str) -> Optional[HostResult]:
        """
        Discover single host.

        Args:
            ip: IP address to check

        Returns:
            Optional[HostResult]: Host result if responsive
        """
        try:
            # Attempt host discovery
            start_time = time.time()
            is_up, ping_time = self.host_discovery.ping_host(
                ip,
                timeout=self.timing_config['ping_timeout']
            )

            if is_up:
                # Reverse DNS lookup
                hostname = NetworkUtils.reverse_dns_lookup(
                    ip,
                    timeout=self.config.dns_timeout
                )

                return HostResult(
                    ip=ip,
                    hostname=hostname,
                    status='up',
                    ping_time=ping_time,
                    scan_time=datetime.now()
                )
            else:
                # Try TCP ping on common ports as fallback
                common_ports = [80, 443, 22, 21, 25, 53]
                for port in common_ports:
                    if NetworkUtils.is_port_open(ip, port, timeout=0.5):
                        return HostResult(
                            ip=ip,
                            hostname=NetworkUtils.reverse_dns_lookup(ip, timeout=1.0),
                            status='up',
                            ping_time=None,
                            scan_time=datetime.now()
                        )

        except Exception as e:
            self.logger.debug(f"Host discovery error for {ip}: {e}")

        return None

    def _scan_ports(self, hosts: List[HostResult]) -> List[HostResult]:
        """
        Scan ports on discovered hosts.

        Args:
            hosts: List of hosts to port scan

        Returns:
            List[HostResult]: Hosts with port scan results
        """
        self.logger.info(f"Starting port scan for {len(hosts)} hosts")

        # Get port list
        from ..utils.config_parser import ConfigManager
        config_manager = ConfigManager()
        ports = config_manager.get_port_list(self.args.ports)
        self.logger.info(f"Scanning {len(ports)} ports per host")

        # Scan each host
        for host in hosts:
            try:
                port_results = self._scan_host_ports(host.ip, ports)
                host.ports = port_results

                # Update statistics
                self.stats.add_ports_scanned(len(ports))
                open_ports = len([p for p in port_results if p.state == 'open'])
                for _ in range(open_ports):
                    self.stats.increment_ports_open()

                self.logger.debug(f"Port scan completed for {host.ip}: {open_ports} open ports")

            except Exception as e:
                self.logger.error(f"Port scan failed for {host.ip}: {e}")

        self.logger.info("Port scanning completed")
        return hosts

    def _scan_host_ports(self, host: str, ports: List[int]) -> List[PortResult]:
        """
        Scan ports on a single host.

        Args:
            host: Host IP address
            ports: List of ports to scan

        Returns:
            List[PortResult]: Port scan results
        """
        port_results = []
        scan_threads = min(self.timing_config['max_port_threads'], len(ports))

        with ThreadPoolExecutor(max_workers=scan_threads) as executor:
            # Determine scan method
            if getattr(self.args, 'syn_scan', False):
                scan_method = self.port_scanner.syn_scan
            elif getattr(self.args, 'udp_scan', False):
                scan_method = self.port_scanner.udp_scan
            else:
                scan_method = self.port_scanner.tcp_connect_scan

            # Submit port scan tasks
            future_to_port = {
                executor.submit(scan_method, host, port, self.timing_config['port_timeout']): port
                for port in ports
            }

            # Collect results
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    is_open = future.result()
                    protocol = 'udp' if getattr(self.args, 'udp_scan', False) else 'tcp'
                    state = 'open' if is_open else 'closed'

                    port_results.append(PortResult(
                        port=port,
                        protocol=protocol,
                        state=state
                    ))

                    # Apply timing delay
                    if self.timing_config['port_scan_delay'] > 0:
                        time.sleep(self.timing_config['port_scan_delay'])

                except Exception as e:
                    self.logger.debug(f"Port scan error {host}:{port}: {e}")

        # Return only open ports for cleaner output
        return [p for p in port_results if p.state == 'open']

    def _detect_services(self, hosts: List[HostResult]) -> List[HostResult]:
        """
        Detect services on open ports.

        Args:
            hosts: Hosts with open ports

        Returns:
            List[HostResult]: Hosts with service information
        """
        self.logger.info("Starting service detection")

        for host in hosts:
            for port in host.ports:
                if port.state == 'open':
                    try:
                        service_info = self.service_detection.detect_service(
                            host.ip, port.port, port.protocol
                        )

                        if service_info:
                            port.service = service_info.get('service')
                            port.version = service_info.get('version')
                            port.banner = service_info.get('banner')

                    except Exception as e:
                        self.logger.debug(f"Service detection failed for {host.ip}:{port.port}: {e}")

        self.logger.info("Service detection completed")
        return hosts

    def _detect_os(self, hosts: List[HostResult]) -> List[HostResult]:
        """
        Detect operating system information.

        Args:
            hosts: Hosts to analyze

        Returns:
            List[HostResult]: Hosts with OS information
        """
        self.logger.info("Starting OS detection")

        for host in hosts:
            try:
                os_info = self.service_detection.detect_os(host.ip)
                if os_info:
                    host.os_info = os_info
            except Exception as e:
                self.logger.debug(f"OS detection failed for {host.ip}: {e}")

        self.logger.info("OS detection completed")
        return hosts

    def _parse_timing_template(self, timing: str) -> Dict[str, Any]:
        """
        Parse timing template into configuration values.

        Args:
            timing: Timing template name

        Returns:
            Dict[str, Any]: Timing configuration
        """
        templates = {
            'paranoid': {
                'ping_timeout': 10.0,
                'port_timeout': 10.0,
                'host_discovery_delay': 5.0,
                'port_scan_delay': 1.0,
                'max_port_threads': 1
            },
            'sneaky': {
                'ping_timeout': 5.0,
                'port_timeout': 5.0,
                'host_discovery_delay': 2.0,
                'port_scan_delay': 0.5,
                'max_port_threads': 5
            },
            'polite': {
                'ping_timeout': 3.0,
                'port_timeout': 3.0,
                'host_discovery_delay': 1.0,
                'port_scan_delay': 0.2,
                'max_port_threads': 10
            },
            'normal': {
                'ping_timeout': 2.0,
                'port_timeout': 3.0,
                'host_discovery_delay': 0.1,
                'port_scan_delay': 0.0,
                'max_port_threads': 25
            },
            'aggressive': {
                'ping_timeout': 1.0,
                'port_timeout': 1.5,
                'host_discovery_delay': 0.0,
                'port_scan_delay': 0.0,
                'max_port_threads': 50
            },
            'insane': {
                'ping_timeout': 0.5,
                'port_timeout': 1.0,
                'host_discovery_delay': 0.0,
                'port_scan_delay': 0.0,
                'max_port_threads': 100
            }
        }

        return templates.get(timing, templates['normal'])

    def _log_scan_completion(self, results: ScanResults):
        """Log scan completion statistics."""
        duration = (results.end_time - results.start_time).total_seconds()
        total_ports = sum(len(host.ports) for host in results.hosts_scanned)

        self.logger.info(f"Scan completed in {duration:.2f} seconds")
        self.logger.info(f"Scanned {results.total_hosts} hosts, {results.hosts_up} up")
        self.logger.info(f"Found {total_ports} open ports total")

        stats = results.scan_stats
        if stats:
            self.logger.info(f"Performance: {stats.get('hosts_per_second', 0):.2f} hosts/sec, "
                           f"{stats.get('ports_per_second', 0):.2f} ports/sec")