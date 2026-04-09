"""
Improved Host Discovery module with sophisticated ping control.

Implements multiple host discovery techniques with nmap-like timing control
and proper OOP design patterns.
"""

import socket
import struct
import time
import random
import platform
import subprocess
import threading
import logging
from typing import List, Optional, Tuple, Dict, Any
from dataclasses import dataclass
from enum import Enum

from .base_scanner import BaseScanner, ScannerType, ScanResult, TimingProfile, AggressionLevel, ConcurrentScanner
from ..utils.config_parser import FarviscanConfig
from ..utils.network_utils import NetworkUtils


class PingType(Enum):
    """Types of ping methods available."""
    ICMP = "icmp"
    TCP = "tcp"
    UDP = "udp"
    ARP = "arp"
    AUTO = "auto"


@dataclass
class PingResult(ScanResult):
    """Extended result class for ping operations."""
    ping_type: PingType = PingType.ICMP
    packets_sent: int = 0
    packets_received: int = 0
    packet_loss: float = 0.0
    min_time: Optional[float] = None
    max_time: Optional[float] = None
    avg_time: Optional[float] = None
    hostname: Optional[str] = None

    def __post_init__(self):
        super().__post_init__()
        if self.packets_sent > 0:
            self.packet_loss = (self.packets_sent - self.packets_received) / self.packets_sent * 100


class PingEngine:
    """Core ping engine with multiple implementation strategies."""

    def __init__(self):
        """Initialize ping engine."""
        self.logger = logging.getLogger(__name__)
        self.system = platform.system().lower()
        self._packet_id_counter = 0
        self._id_lock = threading.Lock()

    def get_unique_packet_id(self) -> int:
        """Get thread-safe unique packet ID."""
        with self._id_lock:
            self._packet_id_counter = (self._packet_id_counter + 1) % 65536
            return self._packet_id_counter

    def icmp_ping(self, host: str, timeout: float = 2.0, count: int = 1,
                 interval: float = 1.0, payload_size: int = 32) -> PingResult:
        """
        Advanced ICMP ping with detailed statistics.

        Args:
            host: Target host
            timeout: Timeout per ping
            count: Number of ping packets
            interval: Interval between pings
            payload_size: Size of ping payload

        Returns:
            PingResult: Detailed ping results
        """
        try:
            # Try raw ICMP first
            result = self._raw_icmp_ping(host, timeout, count, interval, payload_size)
            if result.success or result.packets_sent > 0:
                return result

            # Fallback to system ping
            return self._system_ping(host, timeout, count, interval)

        except Exception as e:
            return PingResult(
                target=host,
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                success=False,
                error_message=f"ICMP ping failed: {e}",
                ping_type=PingType.ICMP
            )

    def _raw_icmp_ping(self, host: str, timeout: float, count: int,
                      interval: float, payload_size: int) -> PingResult:
        """Raw ICMP ping implementation."""
        try:
            # Create raw socket (requires privileges)
            icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            icmp_sock.settimeout(timeout)
        except (PermissionError, OSError) as e:
            return PingResult(
                target=host,
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                success=False,
                error_message=f"Raw socket not available: {e}",
                ping_type=PingType.ICMP
            )

        try:
            dest_addr = socket.gethostbyname(host)
            response_times = []
            packets_sent = 0
            packets_received = 0

            for i in range(count):
                try:
                    packet_id = self.get_unique_packet_id()
                    packet = self._create_icmp_packet(packet_id, i + 1, payload_size)

                    # Send packet
                    start_time = time.time()
                    icmp_sock.sendto(packet, (dest_addr, 0))
                    packets_sent += 1

                    # Wait for reply
                    try:
                        while True:
                            data, addr = icmp_sock.recvfrom(1024)
                            end_time = time.time()

                            if self._parse_icmp_reply(data, packet_id):
                                response_time = (end_time - start_time) * 1000
                                response_times.append(response_time)
                                packets_received += 1
                                break

                    except socket.timeout:
                        pass

                    # Wait interval before next ping (except for last one)
                    if i < count - 1 and interval > 0:
                        time.sleep(interval)

                except Exception as e:
                    self.logger.debug(f"Ping packet {i+1} failed: {e}")

            # Calculate statistics
            success = packets_received > 0
            avg_time = sum(response_times) / len(response_times) if response_times else None
            min_time = min(response_times) if response_times else None
            max_time = max(response_times) if response_times else None

            return PingResult(
                target=host,
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                success=success,
                ping_type=PingType.ICMP,
                packets_sent=packets_sent,
                packets_received=packets_received,
                response_time=avg_time,
                min_time=min_time,
                max_time=max_time,
                avg_time=avg_time,
                hostname=NetworkUtils.reverse_dns_lookup(host, timeout=1.0) if success else None
            )

        finally:
            icmp_sock.close()

    def _create_icmp_packet(self, packet_id: int, sequence: int, payload_size: int) -> bytes:
        """Create ICMP echo request packet."""
        # ICMP header
        icmp_type = 8  # Echo Request
        icmp_code = 0
        icmp_checksum = 0
        icmp_id = packet_id
        icmp_sequence = sequence

        # Create payload
        timestamp = struct.pack('!d', time.time())
        padding_size = max(0, payload_size - len(timestamp) - 8)  # 8 bytes for ICMP header
        padding = b'A' * padding_size
        payload = timestamp + padding

        # Create header without checksum
        header = struct.pack('!BBHHH', icmp_type, icmp_code, icmp_checksum,
                           icmp_id, icmp_sequence)

        # Calculate checksum
        checksum = self._calculate_checksum(header + payload)

        # Recreate header with correct checksum
        header = struct.pack('!BBHHH', icmp_type, icmp_code, checksum,
                           icmp_id, icmp_sequence)

        return header + payload

    def _calculate_checksum(self, data: bytes) -> int:
        """Calculate Internet checksum."""
        if len(data) % 2:
            data += b'\x00'

        checksum = 0
        for i in range(0, len(data), 2):
            word = (data[i] << 8) + data[i + 1]
            checksum += word

        while checksum >> 16:
            checksum = (checksum & 0xFFFF) + (checksum >> 16)

        return (~checksum) & 0xFFFF

    def _parse_icmp_reply(self, data: bytes, expected_id: int) -> bool:
        """Parse ICMP echo reply."""
        try:
            # Skip IP header
            ip_header_length = (data[0] & 0x0F) * 4
            icmp_data = data[ip_header_length:]

            if len(icmp_data) < 8:
                return False

            icmp_type, icmp_code, checksum, packet_id, sequence = struct.unpack(
                '!BBHHH', icmp_data[:8]
            )

            return icmp_type == 0 and packet_id == expected_id

        except (struct.error, IndexError):
            return False

    def _system_ping(self, host: str, timeout: float, count: int, interval: float) -> PingResult:
        """System ping command implementation."""
        try:
            # Build command
            if self.system == 'windows':
                cmd = ['ping', '-n', str(count), '-w', str(int(timeout * 1000)), host]
                if interval != 1.0:
                    # Windows ping doesn't support custom intervals easily
                    pass
            else:
                cmd = ['ping', '-c', str(count), '-W', str(int(timeout)), host]
                if interval != 1.0:
                    cmd.extend(['-i', str(interval)])

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout * count + 5  # Extra buffer
            )

            if result.returncode == 0:
                # Parse output for statistics
                stats = self._parse_ping_output(result.stdout, count)
                stats['success'] = True
                stats['hostname'] = NetworkUtils.reverse_dns_lookup(host, timeout=1.0)
            else:
                stats = {
                    'success': False,
                    'packets_sent': count,
                    'packets_received': 0,
                    'response_time': None
                }

            return PingResult(
                target=host,
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                ping_type=PingType.ICMP,
                **stats
            )

        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            return PingResult(
                target=host,
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                success=False,
                error_message=f"System ping failed: {e}",
                ping_type=PingType.ICMP,
                packets_sent=count,
                packets_received=0
            )

    def _parse_ping_output(self, output: str, expected_count: int) -> Dict[str, Any]:
        """Parse ping command output for statistics."""
        import re

        stats = {
            'packets_sent': expected_count,
            'packets_received': 0,
            'response_time': None,
            'min_time': None,
            'max_time': None,
            'avg_time': None
        }

        try:
            if self.system == 'windows':
                # Parse Windows ping output
                received_match = re.search(r'Received = (\d+)', output)
                if received_match:
                    stats['packets_received'] = int(received_match.group(1))

                # Extract response times
                times = re.findall(r'time[<=](\d+)ms', output)
                if times:
                    times = [float(t) for t in times]
                    stats['response_time'] = sum(times) / len(times)
                    stats['min_time'] = min(times)
                    stats['max_time'] = max(times)
                    stats['avg_time'] = stats['response_time']

            else:
                # Parse Unix ping output
                # Look for "X packets transmitted, Y received"
                packet_match = re.search(r'(\d+) packets transmitted, (\d+) received', output)
                if packet_match:
                    stats['packets_sent'] = int(packet_match.group(1))
                    stats['packets_received'] = int(packet_match.group(2))

                # Look for timing statistics
                timing_match = re.search(r'min/avg/max[^=]*=\s*([\d.]+)/([\d.]+)/([\d.]+)', output)
                if timing_match:
                    stats['min_time'] = float(timing_match.group(1))
                    stats['avg_time'] = float(timing_match.group(2))
                    stats['max_time'] = float(timing_match.group(3))
                    stats['response_time'] = stats['avg_time']

        except (ValueError, AttributeError) as e:
            self.logger.debug(f"Error parsing ping output: {e}")

        return stats

    def tcp_ping(self, host: str, ports: List[int], timeout: float = 1.0) -> PingResult:
        """TCP ping implementation."""
        successful_connections = 0
        response_times = []
        total_ports = len(ports)

        for port in ports:
            try:
                start_time = time.time()
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)

                result = sock.connect_ex((host, port))
                end_time = time.time()
                sock.close()

                if result == 0:
                    successful_connections += 1
                    response_time = (end_time - start_time) * 1000
                    response_times.append(response_time)

            except Exception:
                continue

        success = successful_connections > 0
        avg_time = sum(response_times) / len(response_times) if response_times else None

        return PingResult(
            target=host,
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=success,
            ping_type=PingType.TCP,
            packets_sent=total_ports,
            packets_received=successful_connections,
            response_time=avg_time,
            min_time=min(response_times) if response_times else None,
            max_time=max(response_times) if response_times else None,
            avg_time=avg_time,
            hostname=NetworkUtils.reverse_dns_lookup(host, timeout=1.0) if success else None
        )


class ImprovedHostDiscovery(ConcurrentScanner):
    """Improved host discovery with sophisticated timing control."""

    def __init__(self, config: FarviscanConfig):
        super().__init__(config, ScannerType.HOST_DISCOVERY)
        self.ping_engine = PingEngine()

    def scan(self, target: str, **kwargs) -> List[PingResult]:
        """
        Discover hosts with configurable aggressiveness.

        Args:
            target: Target specification (IP, CIDR, hostname)
            **kwargs: Additional options

        Returns:
            List[PingResult]: Discovery results
        """
        # Extract parameters
        ping_type = kwargs.get('ping_type', PingType.AUTO)
        aggression = kwargs.get('aggression', AggressionLevel.NORMAL)
        max_workers = kwargs.get('max_workers', None)

        # Get timing profile
        timing_profile = self.get_timing_profile(aggression)

        # Setup rate limiter
        self.setup_rate_limiter(timing_profile)

        # Expand target to host list
        from ..utils.network_utils import NetworkUtils
        hosts = NetworkUtils.expand_target(target)

        if not hosts:
            self.logger.warning(f"No hosts found for target: {target}")
            return []

        # Limit hosts for very large networks
        if len(hosts) > 1000 and aggression in [AggressionLevel.PARANOID, AggressionLevel.SNEAKY]:
            self.logger.warning(f"Large network detected ({len(hosts)} hosts). "
                              f"Consider using faster timing for better performance.")

        # Determine number of workers
        if max_workers is None:
            max_workers = min(timing_profile.max_threads, len(hosts))

        self.logger.info(f"Starting host discovery: {len(hosts)} hosts, "
                        f"timing={timing_profile.name}, workers={max_workers}")

        # Perform concurrent discovery
        return self.scan_concurrent(
            hosts,
            max_workers,
            self._discover_single_host,
            ping_type=ping_type,
            timing_profile=timing_profile
        )

    def _discover_single_host(self, host: str, ping_type: PingType,
                            timing_profile: TimingProfile) -> PingResult:
        """Discover a single host."""
        self.log_scan_start(host, ping_type=ping_type.value)

        try:
            if ping_type == PingType.AUTO:
                # Try ICMP first, fallback to TCP
                result = self.ping_engine.icmp_ping(
                    host,
                    timeout=timing_profile.ping_timeout,
                    count=timing_profile.ping_retries + 1,
                    interval=timing_profile.ping_delay
                )

                if not result.success:
                    # Fallback to TCP ping on common ports
                    common_ports = [80, 443, 22, 21, 25, 53]
                    result = self.ping_engine.tcp_ping(host, common_ports, timing_profile.connect_timeout)

            elif ping_type == PingType.ICMP:
                result = self.ping_engine.icmp_ping(
                    host,
                    timeout=timing_profile.ping_timeout,
                    count=timing_profile.ping_retries + 1,
                    interval=timing_profile.ping_delay
                )

            elif ping_type == PingType.TCP:
                # Default TCP ports for discovery
                tcp_ports = [80, 443, 22, 21, 25, 53, 110, 143, 993, 995]
                result = self.ping_engine.tcp_ping(host, tcp_ports, timing_profile.connect_timeout)

            else:
                result = PingResult(
                    target=host,
                    scanner_type=ScannerType.HOST_DISCOVERY,
                    timestamp=time.time(),
                    success=False,
                    error_message=f"Unsupported ping type: {ping_type}",
                    ping_type=ping_type
                )

            self.log_scan_result(result)
            return result

        except Exception as e:
            error_result = PingResult(
                target=host,
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                success=False,
                error_message=str(e),
                ping_type=ping_type
            )
            self.log_scan_result(error_result)
            return error_result

    def ping_sweep(self, network: str, aggression: AggressionLevel = AggressionLevel.NORMAL,
                  ping_type: PingType = PingType.AUTO) -> List[PingResult]:
        """
        Perform network ping sweep with specified aggressiveness.

        Args:
            network: Network CIDR (e.g., "192.168.1.0/24")
            aggression: Timing aggressiveness level
            ping_type: Type of ping to use

        Returns:
            List[PingResult]: Live hosts found
        """
        results = self.scan(network, aggression=aggression, ping_type=ping_type)
        live_hosts = [r for r in results if r.success]

        self.logger.info(f"Ping sweep completed: {len(live_hosts)}/{len(results)} hosts alive")
        return live_hosts


# Register with factory
from .base_scanner import ScannerFactory
ScannerFactory.register_scanner(ScannerType.HOST_DISCOVERY, ImprovedHostDiscovery)