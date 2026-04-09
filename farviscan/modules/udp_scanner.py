"""
UDP Scanner module for Farviscan.

UDP scanning implementations with protocol-specific probes and
response analysis for accurate UDP port state detection.
"""

import socket
import struct
import time
import random
import logging
from typing import List, Dict, Optional, Tuple, Any
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass


@dataclass
class UDPScanResult:
    """UDP scan result for a single port."""
    port: int
    state: str  # 'open', 'closed', 'open|filtered', 'filtered'
    response_time: Optional[float] = None
    service: Optional[str] = None
    response_data: Optional[bytes] = None
    response_length: int = 0


class UDPScanner:
    """Advanced UDP scanning implementation."""

    def __init__(self):
        """Initialize UDP scanner."""
        self.logger = logging.getLogger(__name__)

        # Common UDP services
        self.common_services = {
            53: 'dns', 67: 'dhcp', 68: 'dhcp', 69: 'tftp', 123: 'ntp',
            161: 'snmp', 162: 'snmp-trap', 514: 'syslog', 520: 'rip',
            1900: 'upnp', 5353: 'mdns'
        }

        # Protocol-specific probes
        self.udp_probes = self._load_udp_probes()

    def udp_scan(self, host: str, ports: List[int], timeout: float = 3.0,
                max_threads: int = 20, retries: int = 2) -> List[UDPScanResult]:
        """
        UDP port scan with protocol-specific probes.

        Args:
            host: Target host
            ports: List of ports to scan
            timeout: Response timeout per probe
            max_threads: Maximum concurrent threads
            retries: Number of retries for unresponsive ports

        Returns:
            List[UDPScanResult]: Scan results
        """
        results = []

        # Use fewer threads for UDP scanning to avoid rate limiting
        thread_count = min(max_threads, len(ports))

        with ThreadPoolExecutor(max_workers=thread_count) as executor:
            # Submit scan tasks
            future_to_port = {
                executor.submit(self._udp_scan_single_port, host, port, timeout, retries): port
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
                    self.logger.debug(f"UDP scan failed for {host}:{port}: {e}")

        return sorted(results, key=lambda x: x.port)

    def _udp_scan_single_port(self, host: str, port: int, timeout: float,
                             retries: int) -> Optional[UDPScanResult]:
        """
        Scan a single UDP port.

        Args:
            host: Target host
            port: Target port
            timeout: Response timeout
            retries: Number of retries

        Returns:
            Optional[UDPScanResult]: Scan result
        """
        try:
            # Get appropriate probe for this port
            probes = self._get_port_probes(port)
            best_result = None

            for probe_name, probe_data in probes:
                for attempt in range(retries + 1):
                    try:
                        result = self._send_udp_probe(host, port, probe_data, timeout)

                        if result and result.state == 'open':
                            # Found a definitive open port
                            result.service = self.common_services.get(port, 'unknown')
                            return result
                        elif result and not best_result:
                            # Keep the first result as backup
                            best_result = result

                        # Small delay between retries
                        if attempt < retries:
                            time.sleep(0.1)

                    except Exception as e:
                        self.logger.debug(f"UDP probe {probe_name} failed for {host}:{port}: {e}")

                # Small delay between different probes
                time.sleep(0.05)

            # Return best result or default
            if best_result:
                best_result.service = self.common_services.get(port, 'unknown')
                return best_result
            else:
                return UDPScanResult(port=port, state='open|filtered', service=self.common_services.get(port, 'unknown'))

        except Exception as e:
            self.logger.debug(f"UDP scan error {host}:{port}: {e}")
            return UDPScanResult(port=port, state='filtered')

    def _send_udp_probe(self, host: str, port: int, probe_data: bytes,
                       timeout: float) -> Optional[UDPScanResult]:
        """
        Send UDP probe and analyze response.

        Args:
            host: Target host
            port: Target port
            probe_data: Probe payload
            timeout: Response timeout

        Returns:
            Optional[UDPScanResult]: Scan result
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)

            start_time = time.time()

            # Send probe
            sock.sendto(probe_data, (host, port))

            try:
                # Wait for response
                response, addr = sock.recvfrom(1024)
                end_time = time.time()

                response_time = (end_time - start_time) * 1000

                sock.close()

                # Analyze response
                if response:
                    return UDPScanResult(
                        port=port,
                        state='open',
                        response_time=response_time,
                        response_data=response,
                        response_length=len(response)
                    )

            except socket.timeout:
                # No response - could be open|filtered
                sock.close()
                return UDPScanResult(port=port, state='open|filtered')

        except socket.error as e:
            # Check for ICMP port unreachable
            error_str = str(e).lower()
            if 'port unreachable' in error_str or 'connection refused' in error_str:
                return UDPScanResult(port=port, state='closed')
            else:
                return UDPScanResult(port=port, state='filtered')

        except Exception as e:
            self.logger.debug(f"UDP probe error {host}:{port}: {e}")
            return None

    def _get_port_probes(self, port: int) -> List[Tuple[str, bytes]]:
        """
        Get appropriate probes for a specific port.

        Args:
            port: Target port

        Returns:
            List[Tuple[str, bytes]]: List of (probe_name, probe_data)
        """
        probes = []

        # Add specific probes for known services
        if port in self.udp_probes:
            for probe_name, probe_data in self.udp_probes[port]:
                probes.append((probe_name, probe_data))

        # Add generic probe
        probes.append(('generic', b'farviscan udp probe'))

        return probes

    def _load_udp_probes(self) -> Dict[int, List[Tuple[str, bytes]]]:
        """
        Load UDP probes for specific services.

        Returns:
            Dict[int, List[Tuple[str, bytes]]]: Port -> [(probe_name, probe_data)]
        """
        probes = {}

        # DNS probes
        dns_query = self._create_dns_query('example.com', 'A')
        probes[53] = [('dns_query', dns_query)]

        # DHCP probes
        dhcp_discover = self._create_dhcp_discover()
        probes[67] = [('dhcp_discover', dhcp_discover)]
        probes[68] = [('dhcp_discover', dhcp_discover)]

        # TFTP probes
        tftp_rrq = self._create_tftp_read_request('test.txt')
        probes[69] = [('tftp_rrq', tftp_rrq)]

        # NTP probes
        ntp_request = self._create_ntp_request()
        probes[123] = [('ntp_request', ntp_request)]

        # SNMP probes
        snmp_get = self._create_snmp_get_request()
        probes[161] = [('snmp_get', snmp_get)]

        # Syslog probes
        syslog_msg = self._create_syslog_message()
        probes[514] = [('syslog', syslog_msg)]

        # RIP probes
        rip_request = self._create_rip_request()
        probes[520] = [('rip_request', rip_request)]

        # UPnP probes
        upnp_search = self._create_upnp_search()
        probes[1900] = [('upnp_search', upnp_search)]

        # mDNS probes
        mdns_query = self._create_dns_query('_services._dns-sd._udp.local', 'PTR')
        probes[5353] = [('mdns_query', mdns_query)]

        return probes

    def _create_dns_query(self, domain: str, qtype: str) -> bytes:
        """Create DNS query packet."""
        # DNS header
        transaction_id = random.randint(1, 65535)
        flags = 0x0100  # Standard query
        questions = 1
        answers = 0
        authority = 0
        additional = 0

        header = struct.pack('!HHHHHH', transaction_id, flags, questions,
                           answers, authority, additional)

        # Question section
        question = b''
        for part in domain.split('.'):
            question += struct.pack('!B', len(part)) + part.encode()
        question += b'\x00'  # End of domain name

        # Query type and class
        if qtype == 'A':
            qtype_val = 1
        elif qtype == 'PTR':
            qtype_val = 12
        else:
            qtype_val = 1

        question += struct.pack('!HH', qtype_val, 1)  # IN class

        return header + question

    def _create_dhcp_discover(self) -> bytes:
        """Create DHCP DISCOVER packet."""
        # DHCP header
        op = 1  # Boot request
        htype = 1  # Ethernet
        hlen = 6  # MAC address length
        hops = 0
        xid = random.randint(1, 2**32-1)
        secs = 0
        flags = 0x8000  # Broadcast flag
        ciaddr = 0  # Client IP
        yiaddr = 0  # Your IP
        siaddr = 0  # Server IP
        giaddr = 0  # Gateway IP
        chaddr = bytes([random.randint(0, 255) for _ in range(16)])  # Client hardware address
        sname = b'\x00' * 64  # Server name
        file = b'\x00' * 128  # Boot file name

        # Magic cookie
        magic_cookie = struct.pack('!I', 0x63825363)

        # DHCP options
        options = b''
        options += b'\x35\x01\x01'  # DHCP Message Type: Discover
        options += b'\x37\x03\x01\x03\x06'  # Parameter Request List
        options += b'\xff'  # End option

        header = struct.pack('!BBBBIHHI4I', op, htype, hlen, hops, xid, secs,
                           flags, ciaddr, yiaddr, siaddr, giaddr)

        return header + chaddr + sname + file + magic_cookie + options

    def _create_tftp_read_request(self, filename: str) -> bytes:
        """Create TFTP read request packet."""
        opcode = 1  # Read request
        packet = struct.pack('!H', opcode)
        packet += filename.encode() + b'\x00'
        packet += b'octet\x00'  # Transfer mode
        return packet

    def _create_ntp_request(self) -> bytes:
        """Create NTP request packet."""
        # NTP header
        li_vn_mode = 0x1b  # LI=0, VN=3, Mode=3 (client)
        stratum = 0
        poll = 0
        precision = 0
        root_delay = 0
        root_dispersion = 0
        ref_identifier = 0

        # Timestamps (all zeros for request)
        ref_timestamp = 0
        orig_timestamp = 0
        recv_timestamp = 0
        trans_timestamp = int(time.time()) + 2208988800  # NTP timestamp

        return struct.pack('!BBBBIII4Q', li_vn_mode, stratum, poll, precision,
                          root_delay, root_dispersion, ref_identifier,
                          ref_timestamp, orig_timestamp, recv_timestamp, trans_timestamp)

    def _create_snmp_get_request(self) -> bytes:
        """Create SNMP GET request packet."""
        # Simple SNMP GET for system description (1.3.6.1.2.1.1.1.0)
        community = b'public'

        # ASN.1 encoded SNMP GET request
        snmp_packet = (
            b'\x30\x26'  # SEQUENCE
            b'\x02\x01\x01'  # INTEGER (version 2c)
            b'\x04\x06' + community +  # OCTET STRING (community)
            b'\xa0\x19'  # GetRequest PDU
            b'\x02\x04\x00\x00\x00\x00'  # INTEGER (request-id)
            b'\x02\x01\x00'  # INTEGER (error-status)
            b'\x02\x01\x00'  # INTEGER (error-index)
            b'\x30\x0b'  # SEQUENCE (variable-bindings)
            b'\x30\x09'  # SEQUENCE
            b'\x06\x05\x2b\x06\x01\x02\x01'  # OBJECT IDENTIFIER (1.3.6.1.2.1)
            b'\x05\x00'  # NULL
        )

        return snmp_packet

    def _create_syslog_message(self) -> bytes:
        """Create syslog test message."""
        priority = 134  # Local0.info
        timestamp = time.strftime('%b %d %H:%M:%S')
        hostname = 'farviscan'
        message = 'UDP port scan test message'

        syslog_msg = f'<{priority}>{timestamp} {hostname}: {message}'
        return syslog_msg.encode()

    def _create_rip_request(self) -> bytes:
        """Create RIP request packet."""
        command = 1  # Request
        version = 2  # RIP version 2
        zero = 0

        # RIP entry for default route request
        family = 0
        tag = 0
        network = 0
        netmask = 0
        next_hop = 0
        metric = 16  # Maximum metric (infinity)

        return struct.pack('!BBHHHIIII', command, version, zero, family, tag,
                          network, netmask, next_hop, metric)

    def _create_upnp_search(self) -> bytes:
        """Create UPnP M-SEARCH packet."""
        msearch = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "ST: upnp:rootdevice\r\n"
            "MX: 3\r\n"
            "\r\n"
        )
        return msearch.encode()

    def amplification_scan(self, host: str, ports: List[int],
                          amplification_factor_threshold: float = 2.0) -> List[UDPScanResult]:
        """
        Detect UDP services that can be used for amplification attacks.

        Args:
            host: Target host
            ports: List of ports to check
            amplification_factor_threshold: Minimum amplification factor to report

        Returns:
            List[UDPScanResult]: Services with amplification potential
        """
        amplification_services = []

        for port in ports:
            try:
                result = self._check_amplification_potential(host, port, amplification_factor_threshold)
                if result:
                    amplification_services.append(result)
            except Exception as e:
                self.logger.debug(f"Amplification check failed for {host}:{port}: {e}")

        return amplification_services

    def _check_amplification_potential(self, host: str, port: int,
                                     threshold: float) -> Optional[UDPScanResult]:
        """Check if a UDP service has amplification potential."""
        try:
            probes = self._get_port_probes(port)

            for probe_name, probe_data in probes:
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    sock.settimeout(3.0)

                    # Send probe
                    sock.sendto(probe_data, (host, port))

                    try:
                        # Receive response
                        response, addr = sock.recvfrom(4096)
                        sock.close()

                        # Calculate amplification factor
                        amplification_factor = len(response) / len(probe_data)

                        if amplification_factor >= threshold:
                            return UDPScanResult(
                                port=port,
                                state='open',
                                service=self.common_services.get(port, 'unknown'),
                                response_data=response,
                                response_length=len(response)
                            )

                    except socket.timeout:
                        sock.close()
                        continue

                except Exception:
                    continue

        except Exception as e:
            self.logger.debug(f"Amplification check error {host}:{port}: {e}")

        return None

    def get_service_info(self, host: str, port: int, response_data: bytes) -> Dict[str, Any]:
        """
        Analyze UDP response data to extract service information.

        Args:
            host: Target host
            port: Target port
            response_data: Service response data

        Returns:
            Dict[str, Any]: Service information
        """
        info = {'service': self.common_services.get(port, 'unknown')}

        try:
            if port == 53:  # DNS
                info.update(self._analyze_dns_response(response_data))
            elif port == 123:  # NTP
                info.update(self._analyze_ntp_response(response_data))
            elif port == 161:  # SNMP
                info.update(self._analyze_snmp_response(response_data))
            elif port == 1900:  # UPnP
                info.update(self._analyze_upnp_response(response_data))

        except Exception as e:
            self.logger.debug(f"Service analysis failed for {host}:{port}: {e}")

        return info

    def _analyze_dns_response(self, data: bytes) -> Dict[str, Any]:
        """Analyze DNS response."""
        if len(data) < 12:
            return {}

        # Parse DNS header
        transaction_id, flags, questions, answers, authority, additional = struct.unpack('!HHHHHH', data[:12])

        return {
            'dns_transaction_id': transaction_id,
            'dns_flags': flags,
            'dns_answers': answers,
            'version_info': 'DNS server'
        }

    def _analyze_ntp_response(self, data: bytes) -> Dict[str, Any]:
        """Analyze NTP response."""
        if len(data) < 48:
            return {}

        # Parse NTP header
        li_vn_mode, stratum = struct.unpack('!BB', data[:2])
        version = (li_vn_mode >> 3) & 0x7

        return {
            'ntp_version': version,
            'ntp_stratum': stratum,
            'version_info': f'NTP v{version}, stratum {stratum}'
        }

    def _analyze_snmp_response(self, data: bytes) -> Dict[str, Any]:
        """Analyze SNMP response."""
        if b'public' in data:
            return {
                'snmp_community': 'public',
                'version_info': 'SNMP server (community: public)'
            }
        return {'version_info': 'SNMP server'}

    def _analyze_upnp_response(self, data: bytes) -> Dict[str, Any]:
        """Analyze UPnP response."""
        try:
            response = data.decode('utf-8', errors='ignore')
            if 'HTTP/1.1 200 OK' in response:
                return {
                    'upnp_response': True,
                    'version_info': 'UPnP device'
                }
        except:
            pass

        return {}