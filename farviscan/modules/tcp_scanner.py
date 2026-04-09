"""
TCP Scanner module for Farviscan.

Advanced TCP scanning implementations including various TCP techniques,
stealth scanning, and connection management.
"""

import socket
import struct
import time
import random
import logging
import threading
from typing import List, Dict, Optional, Tuple, Set
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass


@dataclass
class TCPScanResult:
    """TCP scan result for a single port."""
    port: int
    state: str  # 'open', 'closed', 'filtered'
    response_time: Optional[float] = None
    service: Optional[str] = None
    banner: Optional[str] = None


class TCPScanner:
    """Advanced TCP scanning implementation."""

    def __init__(self):
        """Initialize TCP scanner."""
        self.logger = logging.getLogger(__name__)
        self.connection_pool = {}
        self.pool_lock = threading.Lock()

        # Common TCP services
        self.common_services = {
            21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'dns',
            80: 'http', 110: 'pop3', 143: 'imap', 443: 'https', 993: 'imaps',
            995: 'pop3s', 1433: 'mssql', 3306: 'mysql', 3389: 'rdp',
            5432: 'postgresql', 5900: 'vnc'
        }

    def connect_scan(self, host: str, ports: List[int], timeout: float = 3.0,
                    max_threads: int = 50) -> List[TCPScanResult]:
        """
        TCP connect scan - full three-way handshake.

        Args:
            host: Target host
            ports: List of ports to scan
            timeout: Connection timeout
            max_threads: Maximum concurrent connections

        Returns:
            List[TCPScanResult]: Scan results
        """
        results = []

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            # Submit scan tasks
            future_to_port = {
                executor.submit(self._connect_single_port, host, port, timeout): port
                for port in ports
            }

            # Collect results
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    if result:
                        results.append(result)
                except Exception as e:
                    self.logger.debug(f"Connect scan failed for {host}:{port}: {e}")

        return sorted(results, key=lambda x: x.port)

    def _connect_single_port(self, host: str, port: int, timeout: float) -> Optional[TCPScanResult]:
        """
        Connect to a single port.

        Args:
            host: Target host
            port: Target port
            timeout: Connection timeout

        Returns:
            Optional[TCPScanResult]: Scan result if successful
        """
        try:
            start_time = time.time()

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)

            # Attempt connection
            result = sock.connect_ex((host, port))
            end_time = time.time()

            response_time = (end_time - start_time) * 1000

            if result == 0:
                # Connection successful - port is open
                service = self.common_services.get(port, 'unknown')

                # Try to grab banner
                banner = self._grab_quick_banner(sock, timeout=1.0)

                sock.close()

                return TCPScanResult(
                    port=port,
                    state='open',
                    response_time=response_time,
                    service=service,
                    banner=banner
                )
            else:
                # Connection failed - port is closed/filtered
                sock.close()
                return TCPScanResult(
                    port=port,
                    state='closed',
                    response_time=response_time
                )

        except socket.timeout:
            return TCPScanResult(port=port, state='filtered')
        except Exception as e:
            self.logger.debug(f"Connect error {host}:{port}: {e}")
            return TCPScanResult(port=port, state='filtered')

    def syn_scan(self, host: str, ports: List[int], timeout: float = 3.0,
                max_threads: int = 50, source_port: Optional[int] = None) -> List[TCPScanResult]:
        """
        TCP SYN scan (half-open scan) using raw sockets.

        Args:
            host: Target host
            ports: List of ports to scan
            timeout: Response timeout
            max_threads: Maximum concurrent threads
            source_port: Custom source port

        Returns:
            List[TCPScanResult]: Scan results
        """
        try:
            # Check for raw socket capability
            test_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            test_sock.close()
        except PermissionError:
            self.logger.warning("SYN scan requires root/administrator privileges. Falling back to connect scan.")
            return self.connect_scan(host, ports, timeout, max_threads)

        results = []

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            # Submit SYN scan tasks
            future_to_port = {
                executor.submit(self._syn_scan_single_port, host, port, timeout, source_port): port
                for port in ports
            }

            # Collect results
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    if result:
                        results.append(result)
                except Exception as e:
                    self.logger.debug(f"SYN scan failed for {host}:{port}: {e}")

        return sorted(results, key=lambda x: x.port)

    def _syn_scan_single_port(self, host: str, port: int, timeout: float,
                             source_port: Optional[int] = None) -> Optional[TCPScanResult]:
        """
        SYN scan a single port.

        Args:
            host: Target host
            port: Target port
            timeout: Response timeout
            source_port: Custom source port

        Returns:
            Optional[TCPScanResult]: Scan result
        """
        try:
            # Create raw socket
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            raw_sock.settimeout(timeout)

            # Get local IP
            local_ip = self._get_local_ip(host)
            src_port = source_port if source_port else random.randint(1024, 65535)
            seq_num = random.randint(1, 4294967295)

            # Create SYN packet
            syn_packet = self._create_tcp_syn_packet(
                local_ip, host, src_port, port, seq_num
            )

            start_time = time.time()
            raw_sock.sendto(syn_packet, (host, 0))

            # Wait for response
            while True:
                try:
                    data, addr = raw_sock.recvfrom(1024)
                    end_time = time.time()

                    # Parse response
                    response = self._parse_tcp_response(data, src_port, port, seq_num)
                    if response:
                        response_time = (end_time - start_time) * 1000
                        service = self.common_services.get(port, 'unknown')

                        result = TCPScanResult(
                            port=port,
                            state=response,
                            response_time=response_time,
                            service=service if response == 'open' else None
                        )

                        # Send RST to close connection if port is open
                        if response == 'open':
                            self._send_rst_packet(raw_sock, local_ip, host, src_port, port, seq_num + 1)

                        raw_sock.close()
                        return result

                except socket.timeout:
                    break

            raw_sock.close()
            return TCPScanResult(port=port, state='filtered')

        except Exception as e:
            self.logger.debug(f"SYN scan error {host}:{port}: {e}")
            return None

    def _create_tcp_syn_packet(self, src_ip: str, dst_ip: str, src_port: int,
                              dst_port: int, seq_num: int) -> bytes:
        """Create TCP SYN packet."""
        # IP Header
        ip_header = self._create_ip_header(src_ip, dst_ip, len_tcp=20)

        # TCP Header
        tcp_header = self._create_tcp_header(
            src_port, dst_port, seq_num, ack_num=0,
            syn=True, ack=False, rst=False, fin=False
        )

        # Calculate TCP checksum
        pseudo_header = struct.pack('!4s4sBBH',
                                   socket.inet_aton(src_ip),
                                   socket.inet_aton(dst_ip),
                                   0, socket.IPPROTO_TCP, 20)

        tcp_checksum = self._calculate_checksum(pseudo_header + tcp_header)
        tcp_header = tcp_header[:16] + struct.pack('!H', tcp_checksum) + tcp_header[18:]

        return ip_header + tcp_header

    def _create_ip_header(self, src_ip: str, dst_ip: str, len_tcp: int) -> bytes:
        """Create IP header."""
        version = 4
        ihl = 5
        tos = 0
        total_length = 20 + len_tcp  # IP header + TCP header
        identification = random.randint(1, 65535)
        flags = 2  # Don't Fragment
        fragment_offset = 0
        ttl = 64
        protocol = socket.IPPROTO_TCP
        checksum = 0

        src_addr = socket.inet_aton(src_ip)
        dst_addr = socket.inet_aton(dst_ip)

        ip_header = struct.pack('!BBHHHBBH4s4s',
                               (version << 4) + ihl, tos, total_length,
                               identification, (flags << 13) + fragment_offset,
                               ttl, protocol, checksum, src_addr, dst_addr)

        # Calculate checksum
        checksum = self._calculate_checksum(ip_header)
        ip_header = struct.pack('!BBHHHBBH4s4s',
                               (version << 4) + ihl, tos, total_length,
                               identification, (flags << 13) + fragment_offset,
                               ttl, protocol, checksum, src_addr, dst_addr)

        return ip_header

    def _create_tcp_header(self, src_port: int, dst_port: int, seq_num: int, ack_num: int,
                          syn: bool = False, ack: bool = False, rst: bool = False,
                          fin: bool = False, window: int = 8192) -> bytes:
        """Create TCP header."""
        data_offset = 5  # 20 bytes
        reserved = 0

        # Flags
        flags = 0
        if fin:
            flags |= 0x01
        if syn:
            flags |= 0x02
        if rst:
            flags |= 0x04
        if ack:
            flags |= 0x10

        checksum = 0  # Will be calculated later
        urgent_pointer = 0

        tcp_header = struct.pack('!HHLLBBHHH',
                                src_port, dst_port, seq_num, ack_num,
                                (data_offset << 4) + reserved, flags,
                                window, checksum, urgent_pointer)

        return tcp_header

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

    def _parse_tcp_response(self, data: bytes, src_port: int, dst_port: int, seq_num: int) -> Optional[str]:
        """Parse TCP response packet."""
        try:
            # Skip IP header
            ip_header_len = (data[0] & 0x0F) * 4
            tcp_data = data[ip_header_len:]

            if len(tcp_data) < 20:
                return None

            # Parse TCP header
            tcp_src, tcp_dst, tcp_seq, tcp_ack, tcp_offset_flags = struct.unpack(
                '!HHLLH', tcp_data[:14]
            )

            flags = tcp_offset_flags & 0xFF

            # Check if this is a response to our SYN
            if tcp_src == dst_port and tcp_dst == src_port:
                if flags & 0x12 == 0x12:  # SYN + ACK
                    return 'open'
                elif flags & 0x04 == 0x04:  # RST
                    return 'closed'

        except (struct.error, IndexError):
            pass

        return None

    def _send_rst_packet(self, sock: socket.socket, src_ip: str, dst_ip: str,
                        src_port: int, dst_port: int, seq_num: int):
        """Send RST packet to close connection."""
        try:
            rst_packet = self._create_tcp_rst_packet(src_ip, dst_ip, src_port, dst_port, seq_num)
            sock.sendto(rst_packet, (dst_ip, 0))
        except Exception as e:
            self.logger.debug(f"Failed to send RST packet: {e}")

    def _create_tcp_rst_packet(self, src_ip: str, dst_ip: str, src_port: int,
                              dst_port: int, seq_num: int) -> bytes:
        """Create TCP RST packet."""
        ip_header = self._create_ip_header(src_ip, dst_ip, len_tcp=20)

        tcp_header = self._create_tcp_header(
            src_port, dst_port, seq_num, ack_num=0,
            syn=False, ack=False, rst=True, fin=False
        )

        # Calculate TCP checksum
        pseudo_header = struct.pack('!4s4sBBH',
                                   socket.inet_aton(src_ip),
                                   socket.inet_aton(dst_ip),
                                   0, socket.IPPROTO_TCP, 20)

        tcp_checksum = self._calculate_checksum(pseudo_header + tcp_header)
        tcp_header = tcp_header[:16] + struct.pack('!H', tcp_checksum) + tcp_header[18:]

        return ip_header + tcp_header

    def _get_local_ip(self, target_ip: str) -> str:
        """Get local IP address for communication with target."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((target_ip, 80))
                return s.getsockname()[0]
        except:
            return '127.0.0.1'

    def _grab_quick_banner(self, sock: socket.socket, timeout: float = 1.0) -> Optional[str]:
        """Quickly grab banner from an open connection."""
        try:
            sock.settimeout(timeout)

            # Send a simple probe
            sock.send(b'\r\n')

            # Try to receive banner
            banner = sock.recv(512).decode('utf-8', errors='ignore').strip()
            return banner if banner else None

        except:
            return None

    def stealth_scan(self, host: str, ports: List[int], delay_range: Tuple[float, float] = (0.1, 1.0),
                    randomize_ports: bool = True, decoy_ips: Optional[List[str]] = None) -> List[TCPScanResult]:
        """
        Stealth TCP scan with timing randomization and optional decoys.

        Args:
            host: Target host
            ports: List of ports to scan
            delay_range: Random delay range between scans
            randomize_ports: Whether to randomize port order
            decoy_ips: List of decoy IP addresses

        Returns:
            List[TCPScanResult]: Scan results
        """
        results = []

        # Randomize port order
        scan_ports = ports.copy()
        if randomize_ports:
            random.shuffle(scan_ports)

        for port in scan_ports:
            try:
                # Random delay
                delay = random.uniform(delay_range[0], delay_range[1])
                time.sleep(delay)

                # Perform SYN scan
                result = self._syn_scan_single_port(host, port, timeout=5.0)
                if result:
                    results.append(result)

                    if result.state == 'open':
                        self.logger.debug(f"Stealth scan found open port: {host}:{port}")

                # Optional decoy scanning (send packets from decoy IPs)
                if decoy_ips:
                    self._send_decoy_packets(host, port, decoy_ips)

            except Exception as e:
                self.logger.debug(f"Stealth scan error {host}:{port}: {e}")

        return sorted(results, key=lambda x: x.port)

    def _send_decoy_packets(self, host: str, port: int, decoy_ips: List[str]):
        """Send decoy packets to mask the real scan."""
        for decoy_ip in decoy_ips:
            try:
                # Create decoy SYN packet
                src_port = random.randint(1024, 65535)
                seq_num = random.randint(1, 4294967295)

                raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
                raw_sock.settimeout(1.0)

                decoy_packet = self._create_tcp_syn_packet(
                    decoy_ip, host, src_port, port, seq_num
                )

                raw_sock.sendto(decoy_packet, (host, 0))
                raw_sock.close()

                # Small delay between decoy packets
                time.sleep(random.uniform(0.01, 0.1))

            except Exception as e:
                self.logger.debug(f"Decoy packet failed from {decoy_ip}: {e}")

    def ack_scan(self, host: str, ports: List[int], timeout: float = 3.0) -> List[TCPScanResult]:
        """
        TCP ACK scan for firewall detection.

        Args:
            host: Target host
            ports: List of ports to scan
            timeout: Response timeout

        Returns:
            List[TCPScanResult]: Scan results (filtered/unfiltered)
        """
        results = []

        for port in ports:
            try:
                result = self._ack_scan_single_port(host, port, timeout)
                if result:
                    results.append(result)
            except Exception as e:
                self.logger.debug(f"ACK scan error {host}:{port}: {e}")

        return sorted(results, key=lambda x: x.port)

    def _ack_scan_single_port(self, host: str, port: int, timeout: float) -> Optional[TCPScanResult]:
        """ACK scan a single port."""
        try:
            raw_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
            raw_sock.settimeout(timeout)

            local_ip = self._get_local_ip(host)
            src_port = random.randint(1024, 65535)
            seq_num = random.randint(1, 4294967295)

            # Create ACK packet
            ack_packet = self._create_tcp_ack_packet(local_ip, host, src_port, port, seq_num)

            raw_sock.sendto(ack_packet, (host, 0))

            # Wait for RST response
            try:
                data, addr = raw_sock.recvfrom(1024)

                # Parse response
                ip_header_len = (data[0] & 0x0F) * 4
                tcp_data = data[ip_header_len:]

                if len(tcp_data) >= 14:
                    tcp_src, tcp_dst, tcp_seq, tcp_ack, tcp_flags = struct.unpack(
                        '!HHLLH', tcp_data[:14]
                    )

                    flags = tcp_flags & 0xFF

                    if tcp_src == port and tcp_dst == src_port and (flags & 0x04):  # RST
                        raw_sock.close()
                        return TCPScanResult(port=port, state='unfiltered')

            except socket.timeout:
                pass

            raw_sock.close()
            return TCPScanResult(port=port, state='filtered')

        except PermissionError:
            self.logger.debug("ACK scan requires raw socket privileges")
            return None
        except Exception as e:
            self.logger.debug(f"ACK scan error {host}:{port}: {e}")
            return None

    def _create_tcp_ack_packet(self, src_ip: str, dst_ip: str, src_port: int,
                              dst_port: int, seq_num: int) -> bytes:
        """Create TCP ACK packet."""
        ip_header = self._create_ip_header(src_ip, dst_ip, len_tcp=20)

        tcp_header = self._create_tcp_header(
            src_port, dst_port, seq_num, ack_num=0,
            syn=False, ack=True, rst=False, fin=False
        )

        # Calculate TCP checksum
        pseudo_header = struct.pack('!4s4sBBH',
                                   socket.inet_aton(src_ip),
                                   socket.inet_aton(dst_ip),
                                   0, socket.IPPROTO_TCP, 20)

        tcp_checksum = self._calculate_checksum(pseudo_header + tcp_header)
        tcp_header = tcp_header[:16] + struct.pack('!H', tcp_checksum) + tcp_header[18:]

        return ip_header + tcp_header