"""
Network utility functions for Farviscan.

Provides network-related helper functions including IP validation, CIDR parsing,
hostname resolution, and network interface discovery.
"""

import re
import socket
import logging
import ipaddress
import subprocess
import platform
from typing import List, Tuple, Optional, Iterator, Union
from pathlib import Path


logger = logging.getLogger(__name__)


class NetworkUtils:
    """Network utility functions."""

    @staticmethod
    def validate_target(target: str) -> bool:
        """
        Validate target specification (IP, CIDR, hostname).

        Args:
            target: Target specification string

        Returns:
            bool: True if target is valid
        """
        try:
            # Try parsing as IP network (handles single IPs and CIDR)
            ipaddress.ip_network(target, strict=False)
            return True
        except ValueError:
            # Try as hostname
            if NetworkUtils.is_valid_hostname(target):
                return True
            return False

    @staticmethod
    def is_valid_hostname(hostname: str) -> bool:
        """
        Validate hostname format.

        Args:
            hostname: Hostname string

        Returns:
            bool: True if hostname is valid
        """
        if len(hostname) > 255:
            return False

        # Remove trailing dot if present
        if hostname.endswith('.'):
            hostname = hostname[:-1]

        # Check each label
        allowed = re.compile(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$')
        return all(allowed.match(label) for label in hostname.split('.') if label)

    @staticmethod
    def expand_target(target: str) -> List[str]:
        """
        Expand target specification into list of individual IP addresses.

        Args:
            target: Target specification (IP, CIDR, hostname)

        Returns:
            List[str]: List of IP addresses
        """
        try:
            # Try parsing as IP network
            network = ipaddress.ip_network(target, strict=False)
            if network.num_addresses > 65536:  # Limit to avoid memory issues
                logger.warning(f"Target network {target} is very large ({network.num_addresses} hosts)")
                logger.warning("Consider using smaller network ranges")

            return [str(ip) for ip in network.hosts()] if network.num_addresses > 1 else [str(network.network_address)]

        except ValueError:
            # Try resolving as hostname
            try:
                ip = NetworkUtils.resolve_hostname(target)
                return [ip] if ip else []
            except Exception as e:
                logger.error(f"Failed to resolve target {target}: {e}")
                return []

    @staticmethod
    def resolve_hostname(hostname: str, timeout: float = 2.0) -> Optional[str]:
        """
        Resolve hostname to IP address.

        Args:
            hostname: Hostname to resolve
            timeout: DNS resolution timeout

        Returns:
            Optional[str]: IP address or None if resolution fails
        """
        try:
            socket.setdefaulttimeout(timeout)
            ip = socket.gethostbyname(hostname)
            return ip
        except socket.error as e:
            logger.debug(f"DNS resolution failed for {hostname}: {e}")
            return None
        finally:
            socket.setdefaulttimeout(None)

    @staticmethod
    def reverse_dns_lookup(ip: str, timeout: float = 2.0) -> Optional[str]:
        """
        Perform reverse DNS lookup.

        Args:
            ip: IP address
            timeout: DNS timeout

        Returns:
            Optional[str]: Hostname or None if lookup fails
        """
        try:
            socket.setdefaulttimeout(timeout)
            hostname = socket.gethostbyaddr(ip)[0]
            return hostname
        except socket.error:
            return None
        finally:
            socket.setdefaulttimeout(None)

    @staticmethod
    def is_port_open(host: str, port: int, timeout: float = 3.0, protocol: str = 'tcp') -> bool:
        """
        Check if a port is open on a host.

        Args:
            host: Target host
            port: Target port
            timeout: Connection timeout
            protocol: Protocol ('tcp' or 'udp')

        Returns:
            bool: True if port is open
        """
        try:
            if protocol.lower() == 'tcp':
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(timeout)
                result = sock.connect_ex((host, port))
                sock.close()
                return result == 0
            elif protocol.lower() == 'udp':
                # UDP port checking is more complex, this is a basic implementation
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(timeout)
                try:
                    sock.connect((host, port))
                    sock.send(b'test')
                    sock.recv(1024)
                    return True
                except:
                    return False
                finally:
                    sock.close()
            else:
                raise ValueError(f"Unsupported protocol: {protocol}")
        except Exception as e:
            logger.debug(f"Port check failed for {host}:{port}/{protocol}: {e}")
            return False

    @staticmethod
    def get_local_networks() -> List[str]:
        """
        Get local network ranges.

        Returns:
            List[str]: List of local network CIDR ranges
        """
        networks = []
        try:
            # Get network interfaces
            import netifaces
            for interface in netifaces.interfaces():
                addrs = netifaces.ifaddresses(interface)
                if netifaces.AF_INET in addrs:
                    for addr_info in addrs[netifaces.AF_INET]:
                        ip = addr_info.get('addr')
                        netmask = addr_info.get('netmask')
                        if ip and netmask and not ip.startswith('127.'):
                            try:
                                network = ipaddress.IPv4Network(f"{ip}/{netmask}", strict=False)
                                networks.append(str(network))
                            except ValueError:
                                continue
        except ImportError:
            # Fallback method using basic network detection
            logger.debug("netifaces not available, using fallback network detection")
            networks = NetworkUtils._get_local_networks_fallback()

        return networks

    @staticmethod
    def _get_local_networks_fallback() -> List[str]:
        """
        Fallback method to get local networks without netifaces.

        Returns:
            List[str]: List of common local network ranges
        """
        common_ranges = [
            '192.168.0.0/16',
            '10.0.0.0/8',
            '172.16.0.0/12'
        ]

        # Try to detect which range we're in
        try:
            # Get our own IP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(('8.8.8.8', 80))
                local_ip = s.getsockname()[0]

            # Find matching network
            local_addr = ipaddress.IPv4Address(local_ip)
            for range_str in common_ranges:
                network = ipaddress.IPv4Network(range_str)
                if local_addr in network:
                    # Return more specific /24 network
                    specific_network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
                    return [str(specific_network)]

        except Exception as e:
            logger.debug(f"Fallback network detection failed: {e}")

        return ['192.168.1.0/24']  # Default fallback

    @staticmethod
    def ping_host(host: str, timeout: float = 1.0, count: int = 1) -> bool:
        """
        Ping a host using system ping command.

        Args:
            host: Target host
            timeout: Ping timeout
            count: Number of ping packets

        Returns:
            bool: True if host responds to ping
        """
        try:
            system = platform.system().lower()

            if system == 'windows':
                cmd = ['ping', '-n', str(count), '-w', str(int(timeout * 1000)), host]
            else:
                cmd = ['ping', '-c', str(count), '-W', str(int(timeout)), host]

            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout + 2
            )

            return result.returncode == 0

        except (subprocess.TimeoutExpired, FileNotFoundError) as e:
            logger.debug(f"Ping failed for {host}: {e}")
            return False

    @staticmethod
    def get_my_ip() -> Optional[str]:
        """
        Get the local machine's IP address.

        Returns:
            Optional[str]: Local IP address
        """
        try:
            # Connect to a remote server to determine local IP
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect(('8.8.8.8', 80))
                return s.getsockname()[0]
        except Exception:
            return None

    @staticmethod
    def is_private_ip(ip: str) -> bool:
        """
        Check if IP address is private.

        Args:
            ip: IP address string

        Returns:
            bool: True if IP is private
        """
        try:
            addr = ipaddress.IPv4Address(ip)
            return addr.is_private
        except ValueError:
            return False

    @staticmethod
    def calculate_network_size(target: str) -> int:
        """
        Calculate the number of hosts in a network range.

        Args:
            target: Network specification

        Returns:
            int: Number of hosts
        """
        try:
            network = ipaddress.ip_network(target, strict=False)
            return network.num_addresses
        except ValueError:
            return 1  # Single host

    @staticmethod
    def get_network_info(ip: str) -> dict:
        """
        Get network information for an IP address.

        Args:
            ip: IP address

        Returns:
            dict: Network information
        """
        info = {
            'ip': ip,
            'is_private': False,
            'is_loopback': False,
            'is_multicast': False,
            'network_class': 'Unknown',
            'reverse_dns': None
        }

        try:
            addr = ipaddress.IPv4Address(ip)
            info['is_private'] = addr.is_private
            info['is_loopback'] = addr.is_loopback
            info['is_multicast'] = addr.is_multicast

            # Determine network class
            first_octet = int(ip.split('.')[0])
            if 1 <= first_octet <= 126:
                info['network_class'] = 'A'
            elif 128 <= first_octet <= 191:
                info['network_class'] = 'B'
            elif 192 <= first_octet <= 223:
                info['network_class'] = 'C'
            elif 224 <= first_octet <= 239:
                info['network_class'] = 'D (Multicast)'
            elif 240 <= first_octet <= 255:
                info['network_class'] = 'E (Reserved)'

            # Reverse DNS lookup
            info['reverse_dns'] = NetworkUtils.reverse_dns_lookup(ip, timeout=1.0)

        except ValueError:
            pass

        return info


# Convenience functions for backward compatibility
def validate_target(target: str) -> bool:
    """Validate target specification."""
    return NetworkUtils.validate_target(target)


def expand_target(target: str) -> List[str]:
    """Expand target into list of IP addresses."""
    return NetworkUtils.expand_target(target)


def is_port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    """Check if port is open."""
    return NetworkUtils.is_port_open(host, port, timeout)


def ping_host(host: str, timeout: float = 1.0) -> bool:
    """Ping a host."""
    return NetworkUtils.ping_host(host, timeout)