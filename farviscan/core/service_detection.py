"""
Service detection and fingerprinting module for Farviscan.

Implements banner grabbing, service version detection, and basic OS fingerprinting.
"""

import socket
import ssl
import re
import logging
import hashlib
from typing import Dict, Optional, Any, List, Tuple
from ..utils.config_parser import FarviscanConfig


class ServiceDetection:
    """Service detection and fingerprinting implementation."""

    def __init__(self, config: FarviscanConfig):
        """
        Initialize service detection.

        Args:
            config: Farviscan configuration
        """
        self.config = config
        self.logger = logging.getLogger(__name__)

        # Service fingerprint database
        self.service_fingerprints = self._load_service_fingerprints()

        # Common probes for service detection
        self.service_probes = self._load_service_probes()

        # OS fingerprinting patterns
        self.os_fingerprints = self._load_os_fingerprints()

    def detect_service(self, host: str, port: int, protocol: str = 'tcp') -> Optional[Dict[str, str]]:
        """
        Detect service running on a specific port.

        Args:
            host: Target host
            port: Target port
            protocol: Protocol ('tcp' or 'udp')

        Returns:
            Optional[Dict[str, str]]: Service information or None
        """
        if protocol.lower() == 'udp':
            return self._detect_udp_service(host, port)
        else:
            return self._detect_tcp_service(host, port)

    def _detect_tcp_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """
        Detect TCP service.

        Args:
            host: Target host
            port: Target port

        Returns:
            Optional[Dict[str, str]]: Service information
        """
        service_info = {
            'service': 'unknown',
            'version': None,
            'banner': None,
            'cpe': None,  # Common Platform Enumeration
            'os_info': None
        }

        # Try banner grabbing first
        banner = self._grab_banner(host, port)
        if banner:
            service_info['banner'] = banner
            service_info.update(self._analyze_banner(banner, port))

        # Try specific service probes
        probe_results = self._probe_service(host, port)
        if probe_results:
            service_info.update(probe_results)

        # If still unknown, try SSL/TLS detection
        if service_info['service'] == 'unknown' and port in [443, 993, 995, 8443]:
            ssl_info = self._detect_ssl_service(host, port)
            if ssl_info:
                service_info.update(ssl_info)

        return service_info if service_info['service'] != 'unknown' else None

    def _detect_udp_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """
        Detect UDP service.

        Args:
            host: Target host
            port: Target port

        Returns:
            Optional[Dict[str, str]]: Service information
        """
        service_info = {
            'service': 'unknown',
            'version': None,
            'banner': None
        }

        # UDP service detection is more challenging
        # Try common UDP services
        if port == 53:
            dns_info = self._detect_dns_service(host, port)
            if dns_info:
                service_info.update(dns_info)
        elif port == 67 or port == 68:
            service_info['service'] = 'dhcp'
        elif port == 123:
            ntp_info = self._detect_ntp_service(host, port)
            if ntp_info:
                service_info.update(ntp_info)
        elif port == 161:
            snmp_info = self._detect_snmp_service(host, port)
            if snmp_info:
                service_info.update(snmp_info)

        return service_info if service_info['service'] != 'unknown' else None

    def _grab_banner(self, host: str, port: int, timeout: float = 5.0) -> Optional[str]:
        """
        Grab banner from a service.

        Args:
            host: Target host
            port: Target port
            timeout: Connection timeout

        Returns:
            Optional[str]: Service banner
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))

            # Send appropriate probe based on port
            probe = self._get_banner_probe(port)
            if probe:
                sock.send(probe)

            # Receive banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()

            return banner.strip() if banner else None

        except Exception as e:
            self.logger.debug(f"Banner grab failed for {host}:{port}: {e}")
            return None

    def _get_banner_probe(self, port: int) -> Optional[bytes]:
        """
        Get appropriate probe for banner grabbing.

        Args:
            port: Target port

        Returns:
            Optional[bytes]: Probe data
        """
        # HTTP probes
        if port in [80, 8080, 8000, 8001, 8888]:
            return b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n"

        # HTTPS probes
        elif port in [443, 8443]:
            return b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n"

        # FTP probe
        elif port == 21:
            return b"\r\n"

        # SSH probe
        elif port == 22:
            return b"\r\n"

        # SMTP probe
        elif port == 25:
            return b"EHLO farviscan\r\n"

        # POP3 probe
        elif port == 110:
            return b"\r\n"

        # IMAP probe
        elif port == 143:
            return b"A001 CAPABILITY\r\n"

        # Generic probe
        else:
            return b"\r\n"

    def _analyze_banner(self, banner: str, port: int) -> Dict[str, str]:
        """
        Analyze banner to extract service information.

        Args:
            banner: Service banner
            port: Port number

        Returns:
            Dict[str, str]: Extracted service information
        """
        info = {}

        # Check against fingerprint database
        for pattern, service_data in self.service_fingerprints.items():
            if re.search(pattern, banner, re.IGNORECASE):
                info.update(service_data)
                break

        # Common service patterns
        patterns = [
            (r'Apache/(\S+)', 'apache', 1),
            (r'nginx/(\S+)', 'nginx', 1),
            (r'Microsoft-IIS/(\S+)', 'iis', 1),
            (r'OpenSSH[_\s](\S+)', 'ssh', 1),
            (r'vsftpd\s+(\S+)', 'ftp', 1),
            (r'220.*FTP.*[\s\(](\S+)', 'ftp', 1),
            (r'MySQL\s+(\S+)', 'mysql', 1),
            (r'PostgreSQL\s+(\S+)', 'postgresql', 1),
            (r'Microsoft SQL Server\s+(\S+)', 'mssql', 1),
            (r'Postfix', 'smtp', 0),
            (r'Sendmail\s+(\S+)', 'smtp', 1),
            (r'Dovecot.*imapd.*[\s\(](\S+)', 'imap', 1),
        ]

        for pattern, service, version_group in patterns:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                info['service'] = service
                if version_group > 0:
                    info['version'] = match.group(version_group)
                break

        return info

    def _probe_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """
        Probe service with specific requests.

        Args:
            host: Target host
            port: Target port

        Returns:
            Optional[Dict[str, str]]: Service information
        """
        # Try specific probes based on port
        if port in [80, 8080, 8000, 8001, 8888]:
            return self._probe_http_service(host, port)
        elif port == 22:
            return self._probe_ssh_service(host, port)
        elif port == 21:
            return self._probe_ftp_service(host, port)
        elif port == 25:
            return self._probe_smtp_service(host, port)

        return None

    def _probe_http_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """Probe HTTP service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect((host, port))

            request = f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: farviscan/1.0\r\n\r\n"
            sock.send(request.encode())

            response = sock.recv(2048).decode('utf-8', errors='ignore')
            sock.close()

            info = {'service': 'http'}

            # Extract server information
            server_match = re.search(r'Server:\s*([^\r\n]+)', response, re.IGNORECASE)
            if server_match:
                server = server_match.group(1).strip()
                info['version'] = server

                # Parse server details
                if 'Apache' in server:
                    info['service'] = 'apache'
                elif 'nginx' in server:
                    info['service'] = 'nginx'
                elif 'IIS' in server:
                    info['service'] = 'iis'

            return info

        except Exception as e:
            self.logger.debug(f"HTTP probe failed for {host}:{port}: {e}")
            return None

    def _probe_ssh_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """Probe SSH service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect((host, port))

            # SSH sends banner immediately
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()

            if 'SSH' in banner:
                info = {'service': 'ssh', 'banner': banner.strip()}

                # Extract version
                version_match = re.search(r'SSH-(\S+)', banner)
                if version_match:
                    info['version'] = version_match.group(1)

                return info

        except Exception as e:
            self.logger.debug(f"SSH probe failed for {host}:{port}: {e}")

        return None

    def _probe_ftp_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """Probe FTP service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect((host, port))

            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()

            if '220' in banner and 'FTP' in banner:
                info = {'service': 'ftp', 'banner': banner.strip()}

                # Extract FTP server info
                if 'vsftpd' in banner:
                    version_match = re.search(r'vsftpd\s+(\S+)', banner)
                    if version_match:
                        info['version'] = version_match.group(1)

                return info

        except Exception as e:
            self.logger.debug(f"FTP probe failed for {host}:{port}: {e}")

        return None

    def _probe_smtp_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """Probe SMTP service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect((host, port))

            banner = sock.recv(1024).decode('utf-8', errors='ignore')

            if '220' in banner:
                sock.send(b"EHLO farviscan\r\n")
                response = sock.recv(1024).decode('utf-8', errors='ignore')
                sock.close()

                info = {'service': 'smtp', 'banner': banner.strip()}

                # Extract SMTP server info
                if 'Postfix' in banner or 'Postfix' in response:
                    info['service'] = 'postfix'
                elif 'Sendmail' in banner:
                    version_match = re.search(r'Sendmail\s+(\S+)', banner)
                    if version_match:
                        info['version'] = version_match.group(1)

                return info

        except Exception as e:
            self.logger.debug(f"SMTP probe failed for {host}:{port}: {e}")

        return None

    def _detect_ssl_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """
        Detect SSL/TLS service information.

        Args:
            host: Target host
            port: Target port

        Returns:
            Optional[Dict[str, str]]: SSL service information
        """
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()

                    info = {'service': 'ssl/tls'}

                    # Extract certificate information
                    if cert:
                        subject = cert.get('subject', [])
                        for item in subject:
                            for key, value in item:
                                if key == 'commonName':
                                    info['ssl_cn'] = value
                                    break

                        issuer = cert.get('issuer', [])
                        for item in issuer:
                            for key, value in item:
                                if key == 'organizationName':
                                    info['ssl_issuer'] = value
                                    break

                    # Determine service type based on port
                    if port == 443:
                        info['service'] = 'https'
                    elif port == 993:
                        info['service'] = 'imaps'
                    elif port == 995:
                        info['service'] = 'pop3s'

                    return info

        except Exception as e:
            self.logger.debug(f"SSL detection failed for {host}:{port}: {e}")
            return None

    def _detect_dns_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """Detect DNS service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3.0)

            # DNS query for example.com
            query = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
            sock.sendto(query, (host, port))

            response, addr = sock.recvfrom(512)
            sock.close()

            if len(response) > 12:  # Valid DNS response
                return {'service': 'dns', 'version': 'dns-server'}

        except Exception as e:
            self.logger.debug(f"DNS detection failed for {host}:{port}: {e}")

        return None

    def _detect_ntp_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """Detect NTP service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3.0)

            # NTP request packet
            ntp_packet = b'\x1b' + 47 * b'\0'
            sock.sendto(ntp_packet, (host, port))

            response, addr = sock.recvfrom(48)
            sock.close()

            if len(response) == 48:
                return {'service': 'ntp', 'version': 'ntp-server'}

        except Exception as e:
            self.logger.debug(f"NTP detection failed for {host}:{port}: {e}")

        return None

    def _detect_snmp_service(self, host: str, port: int) -> Optional[Dict[str, str]]:
        """Detect SNMP service."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(3.0)

            # SNMP GetRequest for system description
            snmp_packet = b'\x30\x26\x02\x01\x01\x04\x06public\xa0\x19\x02\x04\x00\x00\x00\x00\x02\x01\x00\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06\x01\x02\x01\x05\x00'
            sock.sendto(snmp_packet, (host, port))

            response, addr = sock.recvfrom(1024)
            sock.close()

            if b'\x30' in response:  # SNMP response
                return {'service': 'snmp', 'version': 'snmp-server'}

        except Exception as e:
            self.logger.debug(f"SNMP detection failed for {host}:{port}: {e}")

        return None

    def detect_os(self, host: str) -> Optional[Dict[str, str]]:
        """
        Basic OS detection using various techniques.

        Args:
            host: Target host

        Returns:
            Optional[Dict[str, str]]: OS information
        """
        os_info = {}

        # Try TCP fingerprinting
        tcp_info = self._tcp_os_fingerprint(host)
        if tcp_info:
            os_info.update(tcp_info)

        # Try TTL analysis
        ttl_info = self._analyze_ttl(host)
        if ttl_info:
            os_info.update(ttl_info)

        return os_info if os_info else None

    def _tcp_os_fingerprint(self, host: str) -> Optional[Dict[str, str]]:
        """Basic TCP OS fingerprinting."""
        # This is a simplified OS fingerprinting
        # Real implementation would analyze TCP stack behavior
        return None

    def _analyze_ttl(self, host: str) -> Optional[Dict[str, str]]:
        """Analyze TTL values for OS detection."""
        try:
            # Ping to get TTL
            import subprocess
            import platform

            system = platform.system().lower()
            if system == 'windows':
                result = subprocess.run(
                    ['ping', '-n', '1', host],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
            else:
                result = subprocess.run(
                    ['ping', '-c', '1', host],
                    capture_output=True,
                    text=True,
                    timeout=5
                )

            if result.returncode == 0:
                # Extract TTL
                ttl_match = re.search(r'ttl=(\d+)', result.stdout.lower())
                if ttl_match:
                    ttl = int(ttl_match.group(1))

                    # Common TTL values
                    if ttl <= 64:
                        return {'os_family': 'Linux/Unix', 'ttl': ttl}
                    elif ttl <= 128:
                        return {'os_family': 'Windows', 'ttl': ttl}
                    elif ttl <= 255:
                        return {'os_family': 'Cisco/Network Device', 'ttl': ttl}

        except Exception as e:
            self.logger.debug(f"TTL analysis failed for {host}: {e}")

        return None

    def _load_service_fingerprints(self) -> Dict[str, Dict[str, str]]:
        """Load service fingerprint patterns."""
        return {
            r'Apache/(\S+)': {'service': 'apache', 'type': 'web_server'},
            r'nginx/(\S+)': {'service': 'nginx', 'type': 'web_server'},
            r'Microsoft-IIS/(\S+)': {'service': 'iis', 'type': 'web_server'},
            r'OpenSSH[_\s](\S+)': {'service': 'openssh', 'type': 'ssh_server'},
            r'MySQL\s+(\S+)': {'service': 'mysql', 'type': 'database'},
            r'PostgreSQL\s+(\S+)': {'service': 'postgresql', 'type': 'database'},
        }

    def _load_service_probes(self) -> Dict[str, bytes]:
        """Load service detection probes."""
        return {
            'http': b"GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: farviscan\r\n\r\n",
            'ftp': b"\r\n",
            'ssh': b"\r\n",
            'smtp': b"EHLO farviscan\r\n",
            'pop3': b"QUIT\r\n",
            'imap': b"A001 CAPABILITY\r\n"
        }

    def _load_os_fingerprints(self) -> Dict[str, str]:
        """Load OS fingerprinting patterns."""
        return {
            'Windows': r'Microsoft|Windows|IIS',
            'Linux': r'Linux|Ubuntu|Debian|RedHat|CentOS',
            'Unix': r'Unix|BSD|Solaris|AIX',
            'Mac': r'Mac|Darwin|macOS'
        }