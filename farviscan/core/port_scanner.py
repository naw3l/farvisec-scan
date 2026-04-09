"""
Port scanning module for Farviscan.

Implements various port scanning techniques including TCP connect,
TCP SYN, UDP scanning with proper timing and stealth options.
"""

import socket
import struct
import logging
import random
import time
from typing import List, Optional, Tuple, Dict
from ..utils.config_parser import FarviscanConfig


class PortScanner:
    """Port scanning implementation with multiple techniques."""

    def __init__(self, config: FarviscanConfig):
        """
        Initialize port scanner.

        Args:
            config: Farviscan configuration
        """
        self.config = config
        self.logger = logging.getLogger(__name__)

        # Common ports and their typical services
        self.common_services = {
            21: 'ftp',
            22: 'ssh',
            23: 'telnet',
            25: 'smtp',
            53: 'dns',
            80: 'http',
            110: 'pop3',
            143: 'imap',
            443: 'https',
            993: 'imaps',
            995: 'pop3s',
            1433: 'mssql',
            3306: 'mysql',
            3389: 'rdp',
            5432: 'postgresql',
            5900: 'vnc'
        }

    def tcp_connect_scan(self, host: str, port: int, timeout: float = 3.0) -> bool:
        """
        TCP connect scan - establishes full TCP connection.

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

            # Set socket buffer size for performance
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.config.socket_buffer_size)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, self.config.socket_buffer_size)

            result = sock.connect_ex((host, port))
            sock.close()

            return result == 0

        except Exception as e:
            self.logger.debug(f"TCP connect scan failed for {host}:{port}: {e}")
            return False

    def syn_scan(self, host: str, port: int, timeout: float = 3.0) -> bool:
        """
        TCP SYN scan - half-open scanning using raw sockets.
        Requires root/administrator privileges.

        Args:
            host: Target host
            port: Target port
            timeout: Response timeout

        Returns:
            bool: True if port is open
        """
        try:
            # Create raw socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            sock.settimeout(timeout)

            # Generate random source port
            src_port = random.randint(1024, 65535)
            sequence_num = random.randint(1, 4294967295)

            # Create SYN packet
            syn_packet = self._create_syn_packet(
                src_ip=self._get_local_ip(),
                dst_ip=host,
                src_port=src_port,
                dst_port=port,
                seq_num=sequence_num
            )

            # Send SYN packet
            sock.sendto(syn_packet, (host, 0))

            # Wait for SYN-ACK response
            try:
                while True:
                    data, addr = sock.recvfrom(1024)
                    if self._parse_tcp_response(data, src_port, port, sequence_num):
                        sock.close()
                        return True

            except socket.timeout:
                sock.close()
                return False

        except PermissionError:
            self.logger.debug("SYN scan requires root/administrator privileges")
            # Fallback to TCP connect scan
            return self.tcp_connect_scan(host, port, timeout)

        except Exception as e:
            self.logger.debug(f"SYN scan failed for {host}:{port}: {e}")
            return False

    def _create_syn_packet(self, src_ip: str, dst_ip: str, src_port: int,
                          dst_port: int, seq_num: int) -> bytes:
        """
        Create a TCP SYN packet.

        Args:
            src_ip: Source IP address
            dst_ip: Destination IP address
            src_port: Source port
            dst_port: Destination port
            seq_num: Sequence number

        Returns:
            bytes: Raw SYN packet
        """
        # IP Header
        ip_header = self._create_ip_header(src_ip, dst_ip)

        # TCP Header
        tcp_header = self._create_tcp_header(src_port, dst_port, seq_num, syn=True)

        # Calculate TCP checksum
        tcp_checksum = self._calculate_tcp_checksum(src_ip, dst_ip, tcp_header)

        # Update TCP header with checksum
        tcp_header = tcp_header[:16] + struct.pack('!H', tcp_checksum) + tcp_header[18:]

        return ip_header + tcp_header

    def _create_ip_header(self, src_ip: str, dst_ip: str) -> bytes:
        """Create IP header."""
        version = 4
        ihl = 5  # Internet Header Length
        tos = 0  # Type of Service
        total_length = 40  # IP header (20) + TCP header (20)
        identification = random.randint(1, 65535)
        flags = 2  # Don't Fragment
        fragment_offset = 0
        ttl = 64
        protocol = socket.IPPROTO_TCP
        checksum = 0  # Will be calculated later
        src_addr = socket.inet_aton(src_ip)
        dst_addr = socket.inet_aton(dst_ip)

        ip_header = struct.pack('!BBHHHBBH4s4s',
                               (version << 4) + ihl, tos, total_length,
                               identification, (flags << 13) + fragment_offset,
                               ttl, protocol, checksum, src_addr, dst_addr)

        # Calculate checksum
        checksum = self._calculate_checksum(ip_header)

        # Recreate header with checksum
        ip_header = struct.pack('!BBHHHBBH4s4s',
                               (version << 4) + ihl, tos, total_length,
                               identification, (flags << 13) + fragment_offset,
                               ttl, protocol, checksum, src_addr, dst_addr)

        return ip_header

    def _create_tcp_header(self, src_port: int, dst_port: int, seq_num: int,
                          syn: bool = False, ack: bool = False) -> bytes:
        """Create TCP header."""
        ack_num = 0
        data_offset = 5  # 20 bytes
        reserved = 0

        # Flags
        flags = 0
        if syn:
            flags |= 0x02
        if ack:
            flags |= 0x10

        window_size = 8192
        checksum = 0  # Will be calculated later
        urgent_pointer = 0

        tcp_header = struct.pack('!HHLLBBHHH',
                                src_port, dst_port, seq_num, ack_num,
                                (data_offset << 4) + reserved, flags,
                                window_size, checksum, urgent_pointer)

        return tcp_header

    def _calculate_checksum(self, data: bytes) -> int:
        """Calculate Internet checksum."""
        # Pad data to even length
        if len(data) % 2:
            data += b'\x00'

        # Sum all 16-bit words
        checksum = 0
        for i in range(0, len(data), 2):
            word = (data[i] << 8) + data[i + 1]
            checksum += word

        # Add carry bits and take one's complement
        while checksum >> 16:
            checksum = (checksum & 0xFFFF) + (checksum >> 16)

        return ~checksum & 0xFFFF

    def _calculate_tcp_checksum(self, src_ip: str, dst_ip: str, tcp_header: bytes) -> int:
        """Calculate TCP checksum with pseudo-header."""
        # Pseudo-header
        src_addr = socket.inet_aton(src_ip)
        dst_addr = socket.inet_aton(dst_ip)
        protocol = socket.IPPROTO_TCP
        tcp_length = len(tcp_header)

        pseudo_header = struct.pack('!4s4sBBH', src_addr, dst_addr, 0, protocol, tcp_length)

        # Combine pseudo-header and TCP header
        data = pseudo_header + tcp_header

        return self._calculate_checksum(data)

    def _parse_tcp_response(self, data: bytes, src_port: int, dst_port: int, seq_num: int) -> bool:
        """
        Parse TCP response to determine if SYN-ACK was received.

        Args:
            data: Raw packet data
            src_port: Original source port
            dst_port: Original destination port
            seq_num: Original sequence number

        Returns:
            bool: True if SYN-ACK received (port open)
        """
        try:
            # Skip IP header
            ip_header_len = (data[0] & 0x0f) * 4
            tcp_data = data[ip_header_len:]

            # Parse TCP header
            tcp_header = struct.unpack('!HHLLBBHHH', tcp_data[:20])
            resp_src_port = tcp_header[0]
            resp_dst_port = tcp_header[1]
            resp_ack_num = tcp_header[3]
            flags = tcp_header[5]

            # Check if this is a SYN-ACK response to our packet
            if (resp_src_port == dst_port and
                resp_dst_port == src_port and
                resp_ack_num == seq_num + 1 and
                flags & 0x12 == 0x12):  # SYN + ACK flags
                return True

            # Check for RST response (port closed but host up)
            if (resp_src_port == dst_port and
                resp_dst_port == src_port and
                flags & 0x04 == 0x04):  # RST flag
                return False

        except (struct.error, IndexError):
            pass

        return False

    def _get_local_ip(self) -> str:
        """Get local IP address for raw socket operations."""
        try:
            # Connect to remote server to determine local IP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(('8.8.8.8', 80))
                return s.getsockname()[0]
        except:
            return '127.0.0.1'

    def udp_scan(self, host: str, port: int, timeout: float = 3.0) -> bool:
        """
        UDP port scanning.
        UDP scanning is more complex due to the connectionless nature of UDP.

        Args:
            host: Target host
            port: Target port
            timeout: Response timeout

        Returns:
            bool: True if port appears to be open
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)

            # Choose appropriate payload based on port
            payload = self._get_udp_payload(port)

            # Send UDP packet
            sock.sendto(payload, (host, port))

            try:
                # Try to receive response
                data, addr = sock.recvfrom(1024)
                sock.close()

                # Received a response, port likely open
                return True

            except socket.timeout:
                # No response - could be open or filtered
                # For UDP, we assume open if no ICMP error received
                sock.close()
                return True

        except socket.error as e:
            # Check for ICMP port unreachable
            if "port unreachable" in str(e).lower():
                return False
            else:
                # Other errors, assume filtered/open
                return True

        except Exception as e:
            self.logger.debug(f"UDP scan failed for {host}:{port}: {e}")
            return False

    def _get_udp_payload(self, port: int) -> bytes:
        """
        Get appropriate UDP payload for specific ports.

        Args:
            port: Target port

        Returns:
            bytes: UDP payload
        """
        # DNS query
        if port == 53:
            return b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'

        # DHCP
        elif port == 67 or port == 68:
            return b'\x01\x01\x06\x00\x00\x00\x3d\x1d\x00\x00\x00\x00\x00\x00\x00\x00'

        # SNMP
        elif port == 161:
            return b'\x30\x26\x02\x01\x01\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02\x04\x00\x00\x00\x00'

        # NTP
        elif port == 123:
            return b'\x1b\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'

        # Generic payload
        else:
            return b'farviscan udp probe'

    def scan_port_range(self, host: str, ports: List[int],
                       scan_type: str = 'tcp_connect', timeout: float = 3.0) -> Dict[int, bool]:
        """
        Scan a range of ports on a host.

        Args:
            host: Target host
            ports: List of ports to scan
            scan_type: Type of scan ('tcp_connect', 'syn', 'udp')
            timeout: Scan timeout per port

        Returns:
            Dict[int, bool]: Port scan results
        """
        results = {}

        # Select scan method
        if scan_type == 'syn':
            scan_method = self.syn_scan
        elif scan_type == 'udp':
            scan_method = self.udp_scan
        else:
            scan_method = self.tcp_connect_scan

        # Scan each port
        for port in ports:
            try:
                is_open = scan_method(host, port, timeout)
                results[port] = is_open

                if is_open:
                    service = self.common_services.get(port, 'unknown')
                    self.logger.debug(f"Open port found: {host}:{port} ({service})")

            except Exception as e:
                self.logger.debug(f"Port scan error {host}:{port}: {e}")
                results[port] = False

        return results

    def stealth_scan(self, host: str, ports: List[int], timeout: float = 5.0) -> Dict[int, bool]:
        """
        Stealth scan with randomized timing and port order.

        Args:
            host: Target host
            ports: List of ports to scan
            timeout: Scan timeout per port

        Returns:
            Dict[int, bool]: Port scan results
        """
        results = {}

        # Randomize port order
        randomized_ports = ports.copy()
        random.shuffle(randomized_ports)

        for port in randomized_ports:
            try:
                # Use SYN scan for stealth
                is_open = self.syn_scan(host, port, timeout)
                results[port] = is_open

                # Random delay between scans
                delay = random.uniform(0.1, 1.0)
                time.sleep(delay)

            except Exception as e:
                self.logger.debug(f"Stealth scan error {host}:{port}: {e}")
                results[port] = False

        return results

    def fragment_scan(self, host: str, port: int, timeout: float = 3.0) -> bool:
        """
        Fragmented packet scan to evade firewalls.

        Args:
            host: Target host
            port: Target port
            timeout: Scan timeout

        Returns:
            bool: True if port appears open
        """
        # This is a placeholder for fragment scanning
        # Implementation would require raw packet manipulation with fragmentation
        # For now, fallback to regular SYN scan
        self.logger.debug(f"Fragment scan not fully implemented, using SYN scan for {host}:{port}")
        return self.syn_scan(host, port, timeout)

    def get_service_name(self, port: int, protocol: str = 'tcp') -> str:
        """
        Get service name for a port.

        Args:
            port: Port number
            protocol: Protocol ('tcp' or 'udp')

        Returns:
            str: Service name or 'unknown'
        """
        try:
            service = socket.getservbyport(port, protocol)
            return service
        except OSError:
            # Fallback to common services list
            return self.common_services.get(port, 'unknown')