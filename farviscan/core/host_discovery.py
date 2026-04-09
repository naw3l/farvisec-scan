"""
Host discovery module for Farviscan.

Implements various host discovery techniques including ICMP ping,
TCP ping, ARP scanning, and other methods.
"""

import socket
import struct
import logging
import platform
import subprocess
import time
from typing import Tuple, Optional, List
from ..utils.config_parser import FarviscanConfig
from ..utils.network_utils import NetworkUtils


class HostDiscovery:
    """Host discovery implementation using various techniques."""

    def __init__(self, config: FarviscanConfig):
        """
        Initialize host discovery.

        Args:
            config: Farviscan configuration
        """
        self.config = config
        self.logger = logging.getLogger(__name__)
        self.system = platform.system().lower()

    def ping_host(self, host: str, timeout: float = 2.0) -> Tuple[bool, Optional[float]]:
        """
        Ping a host using the most appropriate method.

        Args:
            host: Target host IP address
            timeout: Ping timeout in seconds

        Returns:
            Tuple[bool, Optional[float]]: (is_alive, response_time_ms)
        """
        # Try ICMP ping first
        result = self.icmp_ping(host, timeout)
        if result[0]:
            return result

        # Fallback to TCP ping on common ports
        return self.tcp_ping(host, [80, 443, 22, 21], timeout)

    def icmp_ping(self, host: str, timeout: float = 2.0, count: int = 1) -> Tuple[bool, Optional[float]]:
        """
        ICMP ping implementation.

        Args:
            host: Target host
            timeout: Ping timeout
            count: Number of ping packets

        Returns:
            Tuple[bool, Optional[float]]: (success, avg_response_time_ms)
        """
        try:
            # Try native Python ICMP implementation first
            result = self._native_icmp_ping(host, timeout, count)
            if result[0] is not None:  # Native implementation succeeded
                return result

            # Fallback to system ping command
            return self._system_ping(host, timeout, count)

        except Exception as e:
            self.logger.debug(f"ICMP ping failed for {host}: {e}")
            return False, None

    def _native_icmp_ping(self, host: str, timeout: float, count: int) -> Tuple[Optional[bool], Optional[float]]:
        """
        Native Python ICMP ping implementation.

        Args:
            host: Target host
            timeout: Timeout in seconds
            count: Number of pings

        Returns:
            Tuple[Optional[bool], Optional[float]]: (success, avg_time_ms) or (None, None) if unsupported
        """
        try:
            # This requires raw sockets (root/admin privileges)
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            sock.settimeout(timeout)
        except PermissionError:
            # Not running with sufficient privileges
            self.logger.debug("Raw sockets not available, falling back to system ping")
            return None, None
        except OSError as e:
            self.logger.debug(f"Cannot create raw socket: {e}")
            return None, None

        try:
            response_times = []
            dest_addr = socket.gethostbyname(host)

            for i in range(count):
                # Create ICMP packet
                packet_id = i + 1
                packet = self._create_icmp_packet(packet_id)

                # Send packet and measure time
                start_time = time.time()
                sock.sendto(packet, (dest_addr, 0))

                # Wait for reply
                try:
                    data, addr = sock.recvfrom(1024)
                    end_time = time.time()

                    # Parse ICMP reply
                    if self._parse_icmp_reply(data, packet_id):
                        response_time = (end_time - start_time) * 1000  # Convert to ms
                        response_times.append(response_time)

                except socket.timeout:
                    continue

                # Delay between pings
                if i < count - 1:
                    time.sleep(0.1)

            sock.close()

            if response_times:
                avg_time = sum(response_times) / len(response_times)
                return True, avg_time
            else:
                return False, None

        except Exception as e:
            sock.close()
            self.logger.debug(f"Native ICMP ping error: {e}")
            return False, None

    def _create_icmp_packet(self, packet_id: int) -> bytes:
        """
        Create ICMP echo request packet.

        Args:
            packet_id: Packet identifier

        Returns:
            bytes: ICMP packet
        """
        # ICMP header: type (8), code (0), checksum (0), id, sequence
        header = struct.pack('!BBHHH', 8, 0, 0, packet_id, 1)

        # Add some data
        data = b'farviscan ping data'

        # Calculate checksum
        checksum = self._calculate_checksum(header + data)

        # Recreate header with correct checksum
        header = struct.pack('!BBHHH', 8, 0, checksum, packet_id, 1)

        return header + data

    def _calculate_checksum(self, data: bytes) -> int:
        """
        Calculate ICMP checksum.

        Args:
            data: Data to checksum

        Returns:
            int: Checksum value
        """
        # Pad data to even length
        if len(data) % 2:
            data += b'\x00'

        # Sum all 16-bit words
        checksum = 0
        for i in range(0, len(data), 2):
            word = (data[i] << 8) + data[i + 1]
            checksum += word

        # Add carry bits and take one's complement
        checksum = (checksum >> 16) + (checksum & 0xffff)
        checksum += (checksum >> 16)
        return ~checksum & 0xffff

    def _parse_icmp_reply(self, data: bytes, expected_id: int) -> bool:
        """
        Parse ICMP reply packet.

        Args:
            data: Raw packet data
            expected_id: Expected packet ID

        Returns:
            bool: True if valid echo reply
        """
        try:
            # Skip IP header (typically 20 bytes)
            ip_header_len = (data[0] & 0x0f) * 4
            icmp_data = data[ip_header_len:]

            # Parse ICMP header
            icmp_type, icmp_code, checksum, packet_id, sequence = struct.unpack(
                '!BBHHH', icmp_data[:8]
            )

            # Check if this is an echo reply for our packet
            return icmp_type == 0 and packet_id == expected_id

        except (struct.error, IndexError):
            return False

    def _system_ping(self, host: str, timeout: float, count: int) -> Tuple[bool, Optional[float]]:
        """
        System ping command implementation.

        Args:
            host: Target host
            timeout: Timeout in seconds
            count: Number of pings

        Returns:
            Tuple[bool, Optional[float]]: (success, avg_response_time_ms)
        """
        try:
            if self.system == 'windows':
                cmd = ['ping', '-n', str(count), '-w', str(int(timeout * 1000)), host]
            else:
                cmd = ['ping', '-c', str(count), '-W', str(int(timeout)), host]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 2
            )

            if result.returncode == 0:
                # Extract response time from output
                response_time = self._extract_ping_time(result.stdout)
                return True, response_time
            else:
                return False, None

        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False, None

    def _extract_ping_time(self, ping_output: str) -> Optional[float]:
        """
        Extract response time from ping output.

        Args:
            ping_output: Ping command output

        Returns:
            Optional[float]: Average response time in milliseconds
        """
        try:
            import re

            if self.system == 'windows':
                # Windows ping output: "Average = 12ms"
                match = re.search(r'Average = (\d+)ms', ping_output)
                if match:
                    return float(match.group(1))

                # Alternative format: "time<1ms" or "time=12ms"
                times = re.findall(r'time[<=](\d+)ms', ping_output)
                if times:
                    return sum(float(t) for t in times) / len(times)

            else:
                # Linux/macOS ping output: "min/avg/max/stddev = 12.345/12.345/12.345/0.000 ms"
                match = re.search(r'min/avg/max[^=]*=\s*[\d.]+/([\d.]+)', ping_output)
                if match:
                    return float(match.group(1))

                # Alternative: extract individual times
                times = re.findall(r'time=([\d.]+)', ping_output)
                if times:
                    return sum(float(t) for t in times) / len(times)

        except (ValueError, AttributeError):
            pass

        return None

    def tcp_ping(self, host: str, ports: List[int], timeout: float = 1.0) -> Tuple[bool, Optional[float]]:
        """
        TCP ping implementation (connect to ports to check if host is alive).

        Args:
            host: Target host
            ports: List of ports to try
            timeout: Connection timeout

        Returns:
            Tuple[bool, Optional[float]]: (success, connection_time_ms)
        """
        for port in ports:
            try:
                start_time = time.time()
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)

                result = sock.connect_ex((host, port))
                end_time = time.time()

                sock.close()

                if result == 0:  # Connection successful
                    response_time = (end_time - start_time) * 1000
                    return True, response_time

            except Exception as e:
                self.logger.debug(f"TCP ping failed for {host}:{port}: {e}")
                continue

        return False, None

    def udp_ping(self, host: str, port: int = 53, timeout: float = 1.0) -> Tuple[bool, Optional[float]]:
        """
        UDP ping implementation (send UDP packet and check for response or ICMP error).

        Args:
            host: Target host
            port: UDP port to use (default: 53 for DNS)
            timeout: Timeout in seconds

        Returns:
            Tuple[bool, Optional[float]]: (success, response_time_ms)
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)

            start_time = time.time()

            # Send UDP packet
            if port == 53:
                # Send DNS query for better reliability
                dns_query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
                sock.sendto(dns_query, (host, port))
            else:
                # Send generic UDP packet
                sock.sendto(b'farviscan udp ping', (host, port))

            try:
                # Try to receive response
                data, addr = sock.recvfrom(1024)
                end_time = time.time()
                response_time = (end_time - start_time) * 1000
                sock.close()
                return True, response_time

            except socket.timeout:
                # No response received, but host might still be up
                # (UDP is connectionless, lack of response doesn't mean host is down)
                sock.close()
                return True, None

        except Exception as e:
            self.logger.debug(f"UDP ping failed for {host}:{port}: {e}")
            return False, None

    def arp_scan(self, network: str) -> List[str]:
        """
        ARP scan for local network discovery.

        Args:
            network: Network CIDR (e.g., "192.168.1.0/24")

        Returns:
            List[str]: List of responding IP addresses
        """
        try:
            # This is a placeholder for ARP scanning
            # Full implementation would require raw packet manipulation
            # For now, we'll use a simplified approach with system commands

            return self._system_arp_scan(network)

        except Exception as e:
            self.logger.debug(f"ARP scan failed for {network}: {e}")
            return []

    def _system_arp_scan(self, network: str) -> List[str]:
        """
        ARP scan using system commands.

        Args:
            network: Network CIDR

        Returns:
            List[str]: List of discovered IP addresses
        """
        discovered_ips = []

        try:
            if self.system == 'windows':
                # Use arp command to check ARP table
                result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
                if result.returncode == 0:
                    import re
                    ips = re.findall(r'(\d+\.\d+\.\d+\.\d+)', result.stdout)
                    discovered_ips.extend(ips)

            else:
                # Linux/macOS: use arp command or ip neighbor
                try:
                    result = subprocess.run(['ip', 'neighbor'], capture_output=True, text=True)
                    if result.returncode == 0:
                        import re
                        ips = re.findall(r'(\d+\.\d+\.\d+\.\d+)', result.stdout)
                        discovered_ips.extend(ips)
                except FileNotFoundError:
                    # Fallback to arp command
                    result = subprocess.run(['arp', '-a'], capture_output=True, text=True)
                    if result.returncode == 0:
                        import re
                        ips = re.findall(r'(\d+\.\d+\.\d+\.\d+)', result.stdout)
                        discovered_ips.extend(ips)

        except Exception as e:
            self.logger.debug(f"System ARP scan error: {e}")

        return list(set(discovered_ips))  # Remove duplicates

    def discover_hosts(self, targets: List[str], method: str = 'auto') -> List[str]:
        """
        Discover live hosts using specified method.

        Args:
            targets: List of IP addresses to check
            method: Discovery method ('icmp', 'tcp', 'udp', 'arp', 'auto')

        Returns:
            List[str]: List of live hosts
        """
        live_hosts = []

        for target in targets:
            try:
                if method == 'icmp':
                    is_alive, _ = self.icmp_ping(target)
                elif method == 'tcp':
                    is_alive, _ = self.tcp_ping(target, [80, 443, 22])
                elif method == 'udp':
                    is_alive, _ = self.udp_ping(target)
                elif method == 'arp':
                    # ARP only works for local network
                    if NetworkUtils.is_private_ip(target):
                        arp_results = self.arp_scan(f"{target}/32")
                        is_alive = target in arp_results
                    else:
                        is_alive = False
                else:  # auto
                    is_alive, _ = self.ping_host(target)

                if is_alive:
                    live_hosts.append(target)

            except Exception as e:
                self.logger.debug(f"Host discovery failed for {target}: {e}")

        return live_hosts