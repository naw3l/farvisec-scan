"""
ICMP Scanner module for Farviscan.

Specialized ICMP scanning implementations including ping sweeps,
ICMP tunneling detection, and network discovery.
"""

import socket
import struct
import time
import logging
import threading
from typing import List, Tuple, Optional, Dict
from concurrent.futures import ThreadPoolExecutor, as_completed


class ICMPScanner:
    """Specialized ICMP scanning implementation."""

    def __init__(self):
        """Initialize ICMP scanner."""
        self.logger = logging.getLogger(__name__)
        self.packet_id_counter = 0
        self.id_lock = threading.Lock()

    def ping_sweep(self, network_hosts: List[str], timeout: float = 2.0,
                   max_threads: int = 50) -> List[Tuple[str, float]]:
        """
        Perform ICMP ping sweep across multiple hosts.

        Args:
            network_hosts: List of IP addresses to ping
            timeout: Ping timeout in seconds
            max_threads: Maximum concurrent threads

        Returns:
            List[Tuple[str, float]]: List of (ip, response_time) for responsive hosts
        """
        responsive_hosts = []

        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            # Submit ping tasks
            future_to_host = {
                executor.submit(self._ping_single_host, host, timeout): host
                for host in network_hosts
            }

            # Collect results
            for future in as_completed(future_to_host):
                host = future_to_host[future]
                try:
                    response_time = future.result()
                    if response_time is not None:
                        responsive_hosts.append((host, response_time))
                except Exception as e:
                    self.logger.debug(f"Ping failed for {host}: {e}")

        self.logger.info(f"Ping sweep completed: {len(responsive_hosts)}/{len(network_hosts)} hosts responded")
        return responsive_hosts

    def _ping_single_host(self, host: str, timeout: float) -> Optional[float]:
        """
        Ping a single host using ICMP.

        Args:
            host: Target IP address
            timeout: Ping timeout

        Returns:
            Optional[float]: Response time in milliseconds, None if no response
        """
        try:
            # Try raw socket first
            return self._raw_icmp_ping(host, timeout)
        except PermissionError:
            # Fall back to system ping
            return self._system_ping_single(host, timeout)

    def _raw_icmp_ping(self, host: str, timeout: float) -> Optional[float]:
        """
        Raw ICMP ping implementation.

        Args:
            host: Target host
            timeout: Timeout in seconds

        Returns:
            Optional[float]: Response time in milliseconds
        """
        try:
            # Create raw socket
            icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            icmp_sock.settimeout(timeout)
        except PermissionError:
            raise  # Re-raise to trigger fallback
        except OSError as e:
            self.logger.debug(f"Cannot create raw socket: {e}")
            return None

        try:
            # Get unique packet ID
            with self.id_lock:
                self.packet_id_counter = (self.packet_id_counter + 1) % 65536
                packet_id = self.packet_id_counter

            # Resolve hostname to IP
            dest_addr = socket.gethostbyname(host)

            # Create and send ICMP packet
            packet = self._create_icmp_echo_request(packet_id)
            start_time = time.time()

            icmp_sock.sendto(packet, (dest_addr, 0))

            # Wait for reply
            while True:
                try:
                    data, addr = icmp_sock.recvfrom(1024)
                    end_time = time.time()

                    # Parse the reply
                    if self._parse_icmp_echo_reply(data, packet_id):
                        response_time = (end_time - start_time) * 1000
                        return response_time

                except socket.timeout:
                    break

        except Exception as e:
            self.logger.debug(f"Raw ICMP ping error for {host}: {e}")
        finally:
            icmp_sock.close()

        return None

    def _create_icmp_echo_request(self, packet_id: int, sequence: int = 1) -> bytes:
        """
        Create ICMP Echo Request packet.

        Args:
            packet_id: Packet identifier
            sequence: Sequence number

        Returns:
            bytes: ICMP packet
        """
        # ICMP header fields
        icmp_type = 8  # Echo Request
        icmp_code = 0
        icmp_checksum = 0  # Will be calculated
        icmp_id = packet_id
        icmp_sequence = sequence

        # Payload data
        timestamp = struct.pack('!d', time.time())
        payload = b'FarviscanICMPProbe' + timestamp

        # Create header without checksum
        header = struct.pack('!BBHHH', icmp_type, icmp_code, icmp_checksum,
                           icmp_id, icmp_sequence)

        # Calculate checksum
        checksum = self._calculate_icmp_checksum(header + payload)

        # Recreate header with checksum
        header = struct.pack('!BBHHH', icmp_type, icmp_code, checksum,
                           icmp_id, icmp_sequence)

        return header + payload

    def _calculate_icmp_checksum(self, data: bytes) -> int:
        """
        Calculate ICMP checksum.

        Args:
            data: ICMP packet data

        Returns:
            int: Checksum value
        """
        # Ensure even length
        if len(data) % 2:
            data += b'\x00'

        # Sum all 16-bit words
        checksum = 0
        for i in range(0, len(data), 2):
            word = (data[i] << 8) + data[i + 1]
            checksum += word

        # Handle overflow
        while checksum >> 16:
            checksum = (checksum & 0xFFFF) + (checksum >> 16)

        # One's complement
        return (~checksum) & 0xFFFF

    def _parse_icmp_echo_reply(self, data: bytes, expected_id: int) -> bool:
        """
        Parse ICMP Echo Reply packet.

        Args:
            data: Raw packet data
            expected_id: Expected packet ID

        Returns:
            bool: True if valid echo reply for our packet
        """
        try:
            # Skip IP header
            ip_header_length = (data[0] & 0x0F) * 4
            icmp_data = data[ip_header_length:]

            # Parse ICMP header
            if len(icmp_data) < 8:
                return False

            icmp_type, icmp_code, checksum, packet_id, sequence = struct.unpack(
                '!BBHHH', icmp_data[:8]
            )

            # Check if this is an Echo Reply (type 0) for our packet
            return icmp_type == 0 and packet_id == expected_id

        except (struct.error, IndexError):
            return False

    def _system_ping_single(self, host: str, timeout: float) -> Optional[float]:
        """
        Single host ping using system command.

        Args:
            host: Target host
            timeout: Timeout in seconds

        Returns:
            Optional[float]: Response time in milliseconds
        """
        try:
            import subprocess
            import platform
            import re

            system = platform.system().lower()

            if system == 'windows':
                cmd = ['ping', '-n', '1', '-w', str(int(timeout * 1000)), host]
            else:
                cmd = ['ping', '-c', '1', '-W', str(int(timeout)), host]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 1
            )

            if result.returncode == 0:
                # Extract time from output
                if system == 'windows':
                    match = re.search(r'time[<=](\d+)ms', result.stdout)
                    if match:
                        return float(match.group(1))
                else:
                    match = re.search(r'time=([\d.]+)', result.stdout)
                    if match:
                        return float(match.group(1))

        except Exception as e:
            self.logger.debug(f"System ping failed for {host}: {e}")

        return None

    def icmp_timestamp_request(self, host: str, timeout: float = 3.0) -> Optional[Dict[str, int]]:
        """
        Send ICMP Timestamp Request.

        Args:
            host: Target host
            timeout: Timeout in seconds

        Returns:
            Optional[Dict[str, int]]: Timestamp information if successful
        """
        try:
            icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            icmp_sock.settimeout(timeout)
        except PermissionError:
            self.logger.debug("ICMP timestamp request requires raw socket privileges")
            return None
        except OSError:
            return None

        try:
            # Create ICMP Timestamp Request packet
            packet_id = int(time.time()) % 65536
            packet = self._create_icmp_timestamp_request(packet_id)

            dest_addr = socket.gethostbyname(host)
            send_time = time.time()

            icmp_sock.sendto(packet, (dest_addr, 0))

            # Wait for reply
            try:
                data, addr = icmp_sock.recvfrom(1024)
                recv_time = time.time()

                # Parse timestamp reply
                timestamps = self._parse_icmp_timestamp_reply(data, packet_id)
                if timestamps:
                    timestamps['rtt_ms'] = int((recv_time - send_time) * 1000)
                    return timestamps

            except socket.timeout:
                pass

        except Exception as e:
            self.logger.debug(f"ICMP timestamp request failed for {host}: {e}")
        finally:
            icmp_sock.close()

        return None

    def _create_icmp_timestamp_request(self, packet_id: int) -> bytes:
        """Create ICMP Timestamp Request packet."""
        icmp_type = 13  # Timestamp Request
        icmp_code = 0
        icmp_checksum = 0
        icmp_id = packet_id
        icmp_sequence = 1

        # Timestamp fields (will be filled by target)
        originate_timestamp = int(time.time() * 1000) % (2**32)
        receive_timestamp = 0
        transmit_timestamp = 0

        # Create packet
        header = struct.pack('!BBHHH', icmp_type, icmp_code, icmp_checksum,
                           icmp_id, icmp_sequence)
        timestamps = struct.pack('!III', originate_timestamp,
                               receive_timestamp, transmit_timestamp)

        # Calculate checksum
        checksum = self._calculate_icmp_checksum(header + timestamps)

        # Recreate with checksum
        header = struct.pack('!BBHHH', icmp_type, icmp_code, checksum,
                           icmp_id, icmp_sequence)

        return header + timestamps

    def _parse_icmp_timestamp_reply(self, data: bytes, expected_id: int) -> Optional[Dict[str, int]]:
        """Parse ICMP Timestamp Reply packet."""
        try:
            # Skip IP header
            ip_header_length = (data[0] & 0x0F) * 4
            icmp_data = data[ip_header_length:]

            if len(icmp_data) < 20:  # ICMP header + timestamps
                return None

            # Parse header
            icmp_type, icmp_code, checksum, packet_id, sequence = struct.unpack(
                '!BBHHH', icmp_data[:8]
            )

            if icmp_type == 14 and packet_id == expected_id:  # Timestamp Reply
                # Parse timestamps
                orig_ts, recv_ts, trans_ts = struct.unpack('!III', icmp_data[8:20])

                return {
                    'originate_timestamp': orig_ts,
                    'receive_timestamp': recv_ts,
                    'transmit_timestamp': trans_ts
                }

        except (struct.error, IndexError):
            pass

        return None

    def icmp_info_request(self, host: str, timeout: float = 3.0) -> bool:
        """
        Send ICMP Information Request (deprecated but sometimes useful).

        Args:
            host: Target host
            timeout: Timeout in seconds

        Returns:
            bool: True if host responds to info request
        """
        try:
            icmp_sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
            icmp_sock.settimeout(timeout)
        except (PermissionError, OSError):
            return False

        try:
            # Create ICMP Information Request packet (type 15)
            packet_id = int(time.time()) % 65536
            icmp_type = 15
            icmp_code = 0
            icmp_checksum = 0
            icmp_id = packet_id
            icmp_sequence = 1

            header = struct.pack('!BBHHH', icmp_type, icmp_code, icmp_checksum,
                               icmp_id, icmp_sequence)

            checksum = self._calculate_icmp_checksum(header)
            header = struct.pack('!BBHHH', icmp_type, icmp_code, checksum,
                               icmp_id, icmp_sequence)

            dest_addr = socket.gethostbyname(host)
            icmp_sock.sendto(header, (dest_addr, 0))

            # Wait for Information Reply (type 16)
            try:
                data, addr = icmp_sock.recvfrom(1024)

                # Parse reply
                ip_header_length = (data[0] & 0x0F) * 4
                icmp_data = data[ip_header_length:]

                if len(icmp_data) >= 8:
                    reply_type, reply_code, _, reply_id, _ = struct.unpack(
                        '!BBHHH', icmp_data[:8]
                    )

                    # Check for Information Reply
                    if reply_type == 16 and reply_id == packet_id:
                        return True

            except socket.timeout:
                pass

        except Exception as e:
            self.logger.debug(f"ICMP info request failed for {host}: {e}")
        finally:
            icmp_sock.close()

        return False

    def detect_icmp_filtering(self, hosts: List[str], timeout: float = 3.0) -> Dict[str, Dict[str, bool]]:
        """
        Detect ICMP filtering by testing different ICMP types.

        Args:
            hosts: List of target hosts
            timeout: Timeout per test

        Returns:
            Dict[str, Dict[str, bool]]: ICMP filtering results per host
        """
        results = {}

        for host in hosts:
            host_results = {
                'echo_request': False,
                'timestamp_request': False,
                'info_request': False
            }

            # Test Echo Request (ping)
            if self._ping_single_host(host, timeout) is not None:
                host_results['echo_request'] = True

            # Test Timestamp Request
            if self.icmp_timestamp_request(host, timeout) is not None:
                host_results['timestamp_request'] = True

            # Test Information Request
            host_results['info_request'] = self.icmp_info_request(host, timeout)

            results[host] = host_results

        return results