"""
Unit tests for network utilities.

Tests network utility functions including IP validation, DNS operations,
and network calculations.
"""

import unittest
import ipaddress
import socket
import subprocess
from unittest.mock import Mock, patch, MagicMock

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from farviscan.utils.network_utils import NetworkUtils


class TestNetworkUtils(unittest.TestCase):
    """Test NetworkUtils class methods."""

    def test_validate_target_valid_ip(self):
        """Test validation of valid IP addresses."""
        valid_ips = [
            "192.168.1.1",
            "10.0.0.1",
            "127.0.0.1",
            "8.8.8.8",
            "255.255.255.255"
        ]

        for ip in valid_ips:
            with self.subTest(ip=ip):
                self.assertTrue(NetworkUtils.validate_target(ip))

    def test_validate_target_valid_cidr(self):
        """Test validation of valid CIDR ranges."""
        valid_cidrs = [
            "192.168.1.0/24",
            "10.0.0.0/8",
            "172.16.0.0/16",
            "192.168.1.100/32",
            "0.0.0.0/0"
        ]

        for cidr in valid_cidrs:
            with self.subTest(cidr=cidr):
                self.assertTrue(NetworkUtils.validate_target(cidr))

    def test_validate_target_valid_hostname(self):
        """Test validation of valid hostnames."""
        valid_hostnames = [
            "example.com",
            "sub.example.com",
            "test-server.local",
            "server1.company.org",
            "a.b.c.d.e.f.com"
        ]

        for hostname in valid_hostnames:
            with self.subTest(hostname=hostname):
                self.assertTrue(NetworkUtils.validate_target(hostname))

    def test_validate_target_invalid(self):
        """Test validation of invalid targets."""
        invalid_targets = [
            "invalid@hostname.com",
            "300.300.300.300",
            "192.168.1.0/35",  # Invalid CIDR
            "192.168.1",        # Incomplete IP
            "",                 # Empty string
            "hostname..com",    # Double dots
            "very-long-hostname-that-exceeds-the-maximum-allowed-length-for-dns-names-which-should-be-limited-to-two-hundred-fifty-five-characters-according-to-the-dns-specification-and-this-hostname-clearly-exceeds-that-limit-by-quite-a-bit.com"
        ]

        for target in invalid_targets:
            with self.subTest(target=target):
                self.assertFalse(NetworkUtils.validate_target(target))

    def test_is_valid_hostname_valid(self):
        """Test hostname validation with valid hostnames."""
        valid_hostnames = [
            "example.com",
            "sub.example.com",
            "test-server",
            "server1.company.org",
            "a.b.c.d.e.f.com",
            "localhost",
            "test",
            "1234",  # Numeric hostname
            "test.123"
        ]

        for hostname in valid_hostnames:
            with self.subTest(hostname=hostname):
                self.assertTrue(NetworkUtils.is_valid_hostname(hostname))

    def test_is_valid_hostname_invalid(self):
        """Test hostname validation with invalid hostnames."""
        invalid_hostnames = [
            "",
            "hostname..com",
            "hostname.com.",  # Trailing dot should be handled but let's test
            "@hostname.com",
            "hostname@.com",
            "host name.com",  # Space
            "-hostname.com",  # Starting with hyphen
            "hostname-.com",  # Ending with hyphen
            "very-long-hostname-that-exceeds-the-maximum-allowed-length-for-dns-names-which-should-be-limited-to-two-hundred-fifty-five-characters-according-to-the-dns-specification-and-this-hostname-clearly-exceeds-that-limit-by-quite-a-bit.com"
        ]

        for hostname in invalid_hostnames:
            with self.subTest(hostname=hostname):
                # Note: trailing dot should actually be handled by the function
                if hostname == "hostname.com.":
                    continue  # Skip this test case
                self.assertFalse(NetworkUtils.is_valid_hostname(hostname))

    def test_is_valid_hostname_trailing_dot(self):
        """Test hostname validation with trailing dot (should be handled)."""
        self.assertTrue(NetworkUtils.is_valid_hostname("example.com."))

    def test_expand_target_single_ip(self):
        """Test expanding single IP address."""
        result = NetworkUtils.expand_target("192.168.1.1")
        self.assertEqual(result, ["192.168.1.1"])

    def test_expand_target_small_cidr(self):
        """Test expanding small CIDR range."""
        result = NetworkUtils.expand_target("192.168.1.0/30")
        expected = ["192.168.1.1", "192.168.1.2"]  # /30 has 2 host addresses
        self.assertEqual(result, expected)

    def test_expand_target_slash_32(self):
        """Test expanding /32 CIDR (single host)."""
        result = NetworkUtils.expand_target("192.168.1.100/32")
        self.assertEqual(result, ["192.168.1.100"])

    def test_expand_target_slash_31(self):
        """Test expanding /31 CIDR (point-to-point)."""
        result = NetworkUtils.expand_target("192.168.1.0/31")
        expected = ["192.168.1.0", "192.168.1.1"]
        self.assertEqual(result, expected)

    @patch('farviscan.utils.network_utils.NetworkUtils.resolve_hostname')
    def test_expand_target_hostname(self, mock_resolve):
        """Test expanding hostname."""
        mock_resolve.return_value = "93.184.216.34"  # example.com IP

        result = NetworkUtils.expand_target("example.com")
        self.assertEqual(result, ["93.184.216.34"])
        mock_resolve.assert_called_once_with("example.com")

    @patch('farviscan.utils.network_utils.NetworkUtils.resolve_hostname')
    def test_expand_target_hostname_resolution_failure(self, mock_resolve):
        """Test expanding hostname that fails to resolve."""
        mock_resolve.return_value = None

        result = NetworkUtils.expand_target("nonexistent.invalid")
        self.assertEqual(result, [])

    def test_expand_target_large_network_warning(self):
        """Test that large networks trigger a warning."""
        with patch('farviscan.utils.network_utils.logger') as mock_logger:
            # This should trigger a warning about large network
            result = NetworkUtils.expand_target("10.0.0.0/8")

            # Should still return results (though it would be huge in real life)
            self.assertGreater(len(result), 1000)
            # Check that warning was logged
            mock_logger.warning.assert_called()

    @patch('socket.gethostbyname')
    def test_resolve_hostname_success(self, mock_gethostbyname):
        """Test successful hostname resolution."""
        mock_gethostbyname.return_value = "93.184.216.34"

        result = NetworkUtils.resolve_hostname("example.com")
        self.assertEqual(result, "93.184.216.34")
        mock_gethostbyname.assert_called_once_with("example.com")

    @patch('socket.gethostbyname')
    def test_resolve_hostname_failure(self, mock_gethostbyname):
        """Test failed hostname resolution."""
        mock_gethostbyname.side_effect = socket.gaierror("Name resolution failed")

        result = NetworkUtils.resolve_hostname("nonexistent.invalid")
        self.assertIsNone(result)

    @patch('socket.setdefaulttimeout')
    @patch('socket.gethostbyname')
    def test_resolve_hostname_timeout(self, mock_gethostbyname, mock_settimeout):
        """Test hostname resolution with custom timeout."""
        mock_gethostbyname.return_value = "93.184.216.34"

        result = NetworkUtils.resolve_hostname("example.com", timeout=5.0)

        self.assertEqual(result, "93.184.216.34")
        # Should set timeout twice (once to custom, once to reset to None)
        self.assertEqual(mock_settimeout.call_count, 2)
        mock_settimeout.assert_any_call(5.0)
        mock_settimeout.assert_any_call(None)

    @patch('socket.gethostbyaddr')
    def test_reverse_dns_lookup_success(self, mock_gethostbyaddr):
        """Test successful reverse DNS lookup."""
        mock_gethostbyaddr.return_value = ("example.com", [], ["93.184.216.34"])

        result = NetworkUtils.reverse_dns_lookup("93.184.216.34")
        self.assertEqual(result, "example.com")

    @patch('socket.gethostbyaddr')
    def test_reverse_dns_lookup_failure(self, mock_gethostbyaddr):
        """Test failed reverse DNS lookup."""
        mock_gethostbyaddr.side_effect = socket.herror("No reverse DNS")

        result = NetworkUtils.reverse_dns_lookup("192.168.1.100")
        self.assertIsNone(result)

    def test_is_port_open_tcp_success(self):
        """Test TCP port check for open port."""
        # Mock successful connection
        with patch('socket.socket') as mock_socket:
            mock_sock = Mock()
            mock_sock.connect_ex.return_value = 0  # Success
            mock_socket.return_value = mock_sock

            result = NetworkUtils.is_port_open("127.0.0.1", 80, protocol="tcp")

            self.assertTrue(result)
            mock_sock.settimeout.assert_called_with(3.0)
            mock_sock.connect_ex.assert_called_with(("127.0.0.1", 80))
            mock_sock.close.assert_called_once()

    def test_is_port_open_tcp_failure(self):
        """Test TCP port check for closed port."""
        with patch('socket.socket') as mock_socket:
            mock_sock = Mock()
            mock_sock.connect_ex.return_value = 1  # Connection refused
            mock_socket.return_value = mock_sock

            result = NetworkUtils.is_port_open("127.0.0.1", 12345, protocol="tcp")

            self.assertFalse(result)
            mock_sock.close.assert_called_once()

    def test_is_port_open_tcp_timeout(self):
        """Test TCP port check with timeout."""
        with patch('socket.socket') as mock_socket:
            mock_sock = Mock()
            mock_sock.connect_ex.side_effect = socket.timeout("Connection timeout")
            mock_socket.return_value = mock_sock

            result = NetworkUtils.is_port_open("192.168.1.100", 80, timeout=1.0)

            self.assertFalse(result)

    def test_is_port_open_udp_basic(self):
        """Test basic UDP port check."""
        with patch('socket.socket') as mock_socket:
            mock_sock = Mock()
            mock_sock.recv.return_value = b"response"
            mock_socket.return_value = mock_sock

            result = NetworkUtils.is_port_open("127.0.0.1", 53, protocol="udp")

            self.assertTrue(result)
            mock_sock.send.assert_called_once_with(b'test')

    def test_is_port_open_invalid_protocol(self):
        """Test port check with invalid protocol."""
        with self.assertRaises(ValueError) as context:
            NetworkUtils.is_port_open("127.0.0.1", 80, protocol="invalid")

        self.assertIn("Unsupported protocol", str(context.exception))

    def test_ping_host_success(self):
        """Test successful ping."""
        with patch('subprocess.run') as mock_run:
            mock_result = Mock()
            mock_result.returncode = 0
            mock_run.return_value = mock_result

            result = NetworkUtils.ping_host("127.0.0.1")

            self.assertTrue(result)

    def test_ping_host_failure(self):
        """Test failed ping."""
        with patch('subprocess.run') as mock_run:
            mock_result = Mock()
            mock_result.returncode = 1  # Ping failed
            mock_run.return_value = mock_result

            result = NetworkUtils.ping_host("192.168.1.200")

            self.assertFalse(result)

    def test_ping_host_timeout(self):
        """Test ping with timeout."""
        with patch('subprocess.run') as mock_run:
            mock_run.side_effect = subprocess.TimeoutExpired("ping", 5)

            result = NetworkUtils.ping_host("192.168.1.200", timeout=2.0)

            self.assertFalse(result)

    def test_get_my_ip(self):
        """Test getting local IP address."""
        with patch('socket.socket') as mock_socket:
            mock_sock = Mock()
            mock_sock.getsockname.return_value = ("192.168.1.100", 12345)
            mock_socket.return_value.__enter__ = Mock(return_value=mock_sock)
            mock_socket.return_value.__exit__ = Mock(return_value=None)

            result = NetworkUtils.get_my_ip()

            self.assertEqual(result, "192.168.1.100")
            mock_sock.connect.assert_called_with(('8.8.8.8', 80))

    def test_get_my_ip_failure(self):
        """Test getting local IP address failure."""
        with patch('socket.socket') as mock_socket:
            mock_socket.side_effect = socket.error("Network error")

            result = NetworkUtils.get_my_ip()

            self.assertIsNone(result)

    def test_is_private_ip_private_addresses(self):
        """Test private IP address detection."""
        private_ips = [
            "192.168.1.1",
            "10.0.0.1",
            "172.16.0.1",
            "127.0.0.1"
        ]

        for ip in private_ips:
            with self.subTest(ip=ip):
                self.assertTrue(NetworkUtils.is_private_ip(ip))

    def test_is_private_ip_public_addresses(self):
        """Test public IP address detection."""
        public_ips = [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "208.67.222.222"
        ]

        for ip in public_ips:
            with self.subTest(ip=ip):
                self.assertFalse(NetworkUtils.is_private_ip(ip))

    def test_is_private_ip_invalid_ip(self):
        """Test private IP check with invalid IP."""
        result = NetworkUtils.is_private_ip("invalid.ip")
        self.assertFalse(result)

    def test_calculate_network_size_single_ip(self):
        """Test network size calculation for single IP."""
        result = NetworkUtils.calculate_network_size("192.168.1.1")
        self.assertEqual(result, 1)

    def test_calculate_network_size_cidr(self):
        """Test network size calculation for CIDR."""
        test_cases = [
            ("192.168.1.0/24", 256),
            ("192.168.1.0/30", 4),
            ("192.168.1.0/32", 1),
            ("10.0.0.0/8", 16777216)
        ]

        for cidr, expected_size in test_cases:
            with self.subTest(cidr=cidr):
                result = NetworkUtils.calculate_network_size(cidr)
                self.assertEqual(result, expected_size)

    def test_calculate_network_size_invalid(self):
        """Test network size calculation with invalid input."""
        result = NetworkUtils.calculate_network_size("invalid")
        self.assertEqual(result, 1)

    def test_get_network_info_basic(self):
        """Test getting network information for IP."""
        with patch('farviscan.utils.network_utils.NetworkUtils.reverse_dns_lookup') as mock_reverse:
            mock_reverse.return_value = "example.com"

            result = NetworkUtils.get_network_info("192.168.1.1")

            expected = {
                'ip': '192.168.1.1',
                'is_private': True,
                'is_loopback': False,
                'is_multicast': False,
                'network_class': 'C',
                'reverse_dns': 'example.com'
            }

            self.assertEqual(result, expected)

    def test_get_network_info_class_a(self):
        """Test network class A detection."""
        result = NetworkUtils.get_network_info("10.0.0.1")
        self.assertEqual(result['network_class'], 'A')

    def test_get_network_info_class_b(self):
        """Test network class B detection."""
        result = NetworkUtils.get_network_info("172.16.0.1")
        self.assertEqual(result['network_class'], 'B')

    def test_get_network_info_loopback(self):
        """Test loopback address detection."""
        result = NetworkUtils.get_network_info("127.0.0.1")
        self.assertTrue(result['is_loopback'])
        self.assertEqual(result['network_class'], 'A')

    def test_get_network_info_multicast(self):
        """Test multicast address detection."""
        result = NetworkUtils.get_network_info("224.0.0.1")
        self.assertTrue(result['is_multicast'])
        self.assertEqual(result['network_class'], 'D (Multicast)')

    def test_get_network_info_invalid_ip(self):
        """Test network info with invalid IP."""
        result = NetworkUtils.get_network_info("invalid.ip")

        expected = {
            'ip': 'invalid.ip',
            'is_private': False,
            'is_loopback': False,
            'is_multicast': False,
            'network_class': 'Unknown',
            'reverse_dns': None
        }

        self.assertEqual(result, expected)


if __name__ == '__main__':
    unittest.main()