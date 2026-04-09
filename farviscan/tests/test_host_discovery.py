"""
Unit tests for improved host discovery functionality.

Tests the sophisticated ping control and OOP-based host discovery system.
"""

import unittest
import time
import socket
import struct
from unittest.mock import Mock, patch, MagicMock, call

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from farviscan.core.improved_host_discovery import (
    PingType, PingResult, PingEngine, ImprovedHostDiscovery
)
from farviscan.core.base_scanner import ScannerType, AggressionLevel
from farviscan.utils.config_parser import FarviscanConfig


class TestPingResult(unittest.TestCase):
    """Test PingResult class functionality."""

    def test_ping_result_creation(self):
        """Test basic PingResult creation."""
        result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.ICMP,
            packets_sent=3,
            packets_received=2,
            response_time=15.0
        )

        self.assertEqual(result.target, "192.168.1.1")
        self.assertEqual(result.ping_type, PingType.ICMP)
        self.assertEqual(result.packets_sent, 3)
        self.assertEqual(result.packets_received, 2)
        self.assertAlmostEqual(result.packet_loss, 33.333333333333336, places=5)  # (3-2)/3*100

    def test_ping_result_no_packet_loss_calculation(self):
        """Test packet loss calculation with zero packets sent."""
        result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=False,
            ping_type=PingType.ICMP,
            packets_sent=0,
            packets_received=0
        )

        self.assertEqual(result.packet_loss, 0.0)

    def test_ping_result_complete_success(self):
        """Test ping result with complete success."""
        result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.ICMP,
            packets_sent=4,
            packets_received=4,
            min_time=10.0,
            max_time=20.0,
            avg_time=15.0
        )

        self.assertEqual(result.packet_loss, 0.0)
        self.assertEqual(result.min_time, 10.0)
        self.assertEqual(result.max_time, 20.0)
        self.assertEqual(result.avg_time, 15.0)


class TestPingEngine(unittest.TestCase):
    """Test PingEngine functionality."""

    def setUp(self):
        """Set up test fixtures."""
        self.ping_engine = PingEngine()

    def test_ping_engine_initialization(self):
        """Test PingEngine initialization."""
        self.assertIsNotNone(self.ping_engine.logger)
        self.assertIsInstance(self.ping_engine.system, str)
        self.assertEqual(self.ping_engine._packet_id_counter, 0)

    def test_get_unique_packet_id(self):
        """Test unique packet ID generation."""
        id1 = self.ping_engine.get_unique_packet_id()
        id2 = self.ping_engine.get_unique_packet_id()

        self.assertEqual(id1, 1)
        self.assertEqual(id2, 2)
        self.assertNotEqual(id1, id2)

    def test_get_unique_packet_id_rollover(self):
        """Test packet ID rollover at 65536."""
        # Set counter near limit
        self.ping_engine._packet_id_counter = 65535

        id1 = self.ping_engine.get_unique_packet_id()
        id2 = self.ping_engine.get_unique_packet_id()

        self.assertEqual(id1, 0)  # Should rollover to 0
        self.assertEqual(id2, 1)

    def test_calculate_checksum_even_length(self):
        """Test checksum calculation with even-length data."""
        data = b'\x08\x00\x00\x00\x12\x34'  # 6 bytes
        checksum = self.ping_engine._calculate_checksum(data)

        # This is a specific test case, the checksum should be calculated correctly
        self.assertIsInstance(checksum, int)
        self.assertGreaterEqual(checksum, 0)
        self.assertLessEqual(checksum, 65535)

    def test_calculate_checksum_odd_length(self):
        """Test checksum calculation with odd-length data."""
        data = b'\x08\x00\x00\x00\x12'  # 5 bytes
        checksum = self.ping_engine._calculate_checksum(data)

        self.assertIsInstance(checksum, int)
        self.assertGreaterEqual(checksum, 0)
        self.assertLessEqual(checksum, 65535)

    def test_create_icmp_packet(self):
        """Test ICMP packet creation."""
        packet = self.ping_engine._create_icmp_packet(
            packet_id=1234,
            sequence=1,
            payload_size=32
        )

        # Basic validation
        self.assertIsInstance(packet, bytes)
        self.assertGreaterEqual(len(packet), 8)  # At least ICMP header

        # Parse header to verify structure
        header = struct.unpack('!BBHHH', packet[:8])
        icmp_type, icmp_code, checksum, packet_id, sequence = header

        self.assertEqual(icmp_type, 8)  # Echo Request
        self.assertEqual(icmp_code, 0)
        self.assertEqual(packet_id, 1234)
        self.assertEqual(sequence, 1)
        self.assertGreater(checksum, 0)

    def test_parse_icmp_reply_valid(self):
        """Test parsing valid ICMP reply."""
        # Create mock ICMP reply packet
        # IP header (20 bytes) + ICMP header (8 bytes)
        ip_header = b'\x45\x00\x00\x1c\x00\x00\x00\x00\x40\x01\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01'
        icmp_header = struct.pack('!BBHHH', 0, 0, 0, 1234, 1)  # Echo Reply, ID=1234
        packet = ip_header + icmp_header

        result = self.ping_engine._parse_icmp_reply(packet, 1234)
        self.assertTrue(result)

    def test_parse_icmp_reply_wrong_id(self):
        """Test parsing ICMP reply with wrong packet ID."""
        ip_header = b'\x45\x00\x00\x1c\x00\x00\x00\x00\x40\x01\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01'
        icmp_header = struct.pack('!BBHHH', 0, 0, 0, 5678, 1)  # Different ID
        packet = ip_header + icmp_header

        result = self.ping_engine._parse_icmp_reply(packet, 1234)
        self.assertFalse(result)

    def test_parse_icmp_reply_wrong_type(self):
        """Test parsing ICMP reply with wrong type."""
        ip_header = b'\x45\x00\x00\x1c\x00\x00\x00\x00\x40\x01\x00\x00\x7f\x00\x00\x01\x7f\x00\x00\x01'
        icmp_header = struct.pack('!BBHHH', 8, 0, 0, 1234, 1)  # Echo Request instead of Reply
        packet = ip_header + icmp_header

        result = self.ping_engine._parse_icmp_reply(packet, 1234)
        self.assertFalse(result)

    def test_parse_icmp_reply_malformed_packet(self):
        """Test parsing malformed ICMP packet."""
        # Too short packet
        packet = b'\x45\x00\x00\x1c'

        result = self.ping_engine._parse_icmp_reply(packet, 1234)
        self.assertFalse(result)

    @patch('subprocess.run')
    def test_system_ping_success_windows(self, mock_run):
        """Test successful system ping on Windows."""
        with patch.object(self.ping_engine, 'system', 'windows'):
            mock_result = Mock()
            mock_result.returncode = 0
            mock_result.stdout = "Packets: Sent = 4, Received = 4, Lost = 0\ntime<1ms"
            mock_run.return_value = mock_result

            result = self.ping_engine._system_ping("127.0.0.1", 1.0, 4, 1.0)

            self.assertTrue(result.success)
            self.assertEqual(result.ping_type, PingType.ICMP)
            self.assertEqual(result.packets_sent, 4)

            # Check command was built correctly for Windows
            expected_cmd = ['ping', '-n', '4', '-w', '1000', '127.0.0.1']
            mock_run.assert_called_once()
            actual_cmd = mock_run.call_args[0][0]
            self.assertEqual(actual_cmd, expected_cmd)

    @patch('subprocess.run')
    def test_system_ping_success_unix(self, mock_run):
        """Test successful system ping on Unix."""
        with patch.object(self.ping_engine, 'system', 'linux'):
            mock_result = Mock()
            mock_result.returncode = 0
            mock_result.stdout = "4 packets transmitted, 4 received, 0% packet loss\nmin/avg/max = 1.0/2.0/3.0 ms"
            mock_run.return_value = mock_result

            result = self.ping_engine._system_ping("127.0.0.1", 1.0, 4, 0.5)

            self.assertTrue(result.success)
            self.assertEqual(result.ping_type, PingType.ICMP)

            # Check command includes interval
            expected_cmd = ['ping', '-c', '4', '-W', '1', '127.0.0.1', '-i', '0.5']
            mock_run.assert_called_once()
            actual_cmd = mock_run.call_args[0][0]
            self.assertEqual(actual_cmd, expected_cmd)

    @patch('subprocess.run')
    def test_system_ping_failure(self, mock_run):
        """Test failed system ping."""
        mock_result = Mock()
        mock_result.returncode = 1
        mock_run.return_value = mock_result

        result = self.ping_engine._system_ping("192.168.1.200", 1.0, 1, 1.0)

        self.assertFalse(result.success)
        self.assertEqual(result.packets_sent, 1)
        self.assertEqual(result.packets_received, 0)

    def test_parse_ping_output_windows(self):
        """Test parsing Windows ping output."""
        with patch.object(self.ping_engine, 'system', 'windows'):
            output = """
            Pinging 127.0.0.1 with 32 bytes of data:
            Reply from 127.0.0.1: bytes=32 time<1ms TTL=128
            Reply from 127.0.0.1: bytes=32 time<1ms TTL=128

            Ping statistics for 127.0.0.1:
                Packets: Sent = 2, Received = 2, Lost = 0 (0% loss),
            """

            stats = self.ping_engine._parse_ping_output(output, 2)

            self.assertEqual(stats['packets_sent'], 2)
            self.assertEqual(stats['packets_received'], 2)

    def test_parse_ping_output_unix(self):
        """Test parsing Unix ping output."""
        with patch.object(self.ping_engine, 'system', 'linux'):
            output = """
            PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
            64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.123 ms
            64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=0.456 ms

            --- 127.0.0.1 ping statistics ---
            2 packets transmitted, 2 received, 0% packet loss, time 1001ms
            rtt min/avg/max/mdev = 0.123/0.289/0.456/0.166 ms
            """

            stats = self.ping_engine._parse_ping_output(output, 2)

            self.assertEqual(stats['packets_sent'], 2)
            self.assertEqual(stats['packets_received'], 2)
            self.assertEqual(stats['min_time'], 0.123)
            self.assertEqual(stats['avg_time'], 0.289)
            self.assertEqual(stats['max_time'], 0.456)

    @patch('socket.socket')
    def test_tcp_ping_success(self, mock_socket):
        """Test successful TCP ping."""
        mock_sock = Mock()
        mock_sock.connect_ex.return_value = 0  # Success
        mock_socket.return_value = mock_sock

        result = self.ping_engine.tcp_ping("127.0.0.1", [80, 443], timeout=1.0)

        self.assertTrue(result.success)
        self.assertEqual(result.ping_type, PingType.TCP)
        self.assertEqual(result.packets_sent, 2)
        self.assertEqual(result.packets_received, 2)  # Both ports successful

    @patch('socket.socket')
    def test_tcp_ping_partial_success(self, mock_socket):
        """Test TCP ping with partial success."""
        mock_sock = Mock()
        # First port succeeds, second fails
        mock_sock.connect_ex.side_effect = [0, 1]
        mock_socket.return_value = mock_sock

        result = self.ping_engine.tcp_ping("127.0.0.1", [80, 443], timeout=1.0)

        self.assertTrue(result.success)  # At least one succeeded
        self.assertEqual(result.packets_sent, 2)
        self.assertEqual(result.packets_received, 1)

    @patch('socket.socket')
    def test_tcp_ping_complete_failure(self, mock_socket):
        """Test TCP ping with complete failure."""
        mock_sock = Mock()
        mock_sock.connect_ex.return_value = 1  # Connection refused
        mock_socket.return_value = mock_sock

        result = self.ping_engine.tcp_ping("192.168.1.200", [80, 443], timeout=1.0)

        self.assertFalse(result.success)
        self.assertEqual(result.packets_sent, 2)
        self.assertEqual(result.packets_received, 0)

    @patch('socket.socket')
    def test_tcp_ping_exception_handling(self, mock_socket):
        """Test TCP ping with socket exception."""
        mock_socket.side_effect = socket.error("Socket error")

        result = self.ping_engine.tcp_ping("127.0.0.1", [80], timeout=1.0)

        self.assertFalse(result.success)

    @patch('farviscan.core.improved_host_discovery.PingEngine._raw_icmp_ping')
    @patch('farviscan.core.improved_host_discovery.PingEngine._system_ping')
    def test_icmp_ping_raw_success(self, mock_system_ping, mock_raw_ping):
        """Test ICMP ping using raw socket successfully."""
        mock_raw_result = PingResult(
            target="127.0.0.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.ICMP,
            packets_sent=1,
            packets_received=1
        )
        mock_raw_ping.return_value = mock_raw_result

        result = self.ping_engine.icmp_ping("127.0.0.1", timeout=2.0, count=1)

        self.assertTrue(result.success)
        mock_raw_ping.assert_called_once()
        mock_system_ping.assert_not_called()

    @patch('farviscan.core.improved_host_discovery.PingEngine._raw_icmp_ping')
    @patch('farviscan.core.improved_host_discovery.PingEngine._system_ping')
    def test_icmp_ping_fallback_to_system(self, mock_system_ping, mock_raw_ping):
        """Test ICMP ping fallback to system ping."""
        # Raw ping fails
        mock_raw_result = PingResult(
            target="127.0.0.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=False,
            ping_type=PingType.ICMP,
            packets_sent=0,
            packets_received=0
        )
        mock_raw_ping.return_value = mock_raw_result

        # System ping succeeds
        mock_system_result = PingResult(
            target="127.0.0.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.ICMP,
            packets_sent=1,
            packets_received=1
        )
        mock_system_ping.return_value = mock_system_result

        result = self.ping_engine.icmp_ping("127.0.0.1", timeout=2.0, count=1)

        self.assertTrue(result.success)
        mock_raw_ping.assert_called_once()
        mock_system_ping.assert_called_once()


class TestImprovedHostDiscovery(unittest.TestCase):
    """Test ImprovedHostDiscovery functionality."""

    def setUp(self):
        """Set up test fixtures."""
        self.config = FarviscanConfig()
        self.discovery = ImprovedHostDiscovery(self.config)

    def test_host_discovery_initialization(self):
        """Test host discovery initialization."""
        self.assertEqual(self.discovery.scanner_type, ScannerType.HOST_DISCOVERY)
        self.assertIsInstance(self.discovery.ping_engine, PingEngine)

    @patch('farviscan.utils.network_utils.NetworkUtils.expand_target')
    def test_scan_empty_target_list(self, mock_expand):
        """Test scanning with empty target list."""
        mock_expand.return_value = []

        results = self.discovery.scan("invalid.target")

        self.assertEqual(results, [])
        mock_expand.assert_called_once_with("invalid.target")

    @patch('farviscan.utils.network_utils.NetworkUtils.expand_target')
    @patch.object(ImprovedHostDiscovery, '_discover_single_host')
    def test_scan_single_host(self, mock_discover, mock_expand):
        """Test scanning single host."""
        mock_expand.return_value = ["192.168.1.1"]

        mock_result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.ICMP
        )
        mock_discover.return_value = mock_result

        results = self.discovery.scan("192.168.1.1", ping_type=PingType.ICMP)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].target, "192.168.1.1")
        self.assertTrue(results[0].success)

    @patch('farviscan.utils.network_utils.NetworkUtils.expand_target')
    def test_scan_large_network_warning(self, mock_expand):
        """Test scanning large network triggers warning."""
        # Create a large list of hosts
        large_host_list = [f"192.168.{i}.1" for i in range(1, 1002)]  # 1001 hosts
        mock_expand.return_value = large_host_list

        with patch.object(self.discovery, 'logger') as mock_logger:
            with patch.object(self.discovery, 'scan_concurrent') as mock_concurrent:
                mock_concurrent.return_value = []

                self.discovery.scan("192.168.0.0/16", aggression=AggressionLevel.PARANOID)

                # Should log warning about large network
                mock_logger.warning.assert_called()
                warning_call = mock_logger.warning.call_args[0][0]
                self.assertIn("Large network detected", warning_call)

    def test_discover_single_host_auto_icmp_success(self):
        """Test single host discovery with auto mode - ICMP success."""
        timing_profile = self.discovery.get_timing_profile(AggressionLevel.NORMAL)

        mock_icmp_result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.ICMP
        )

        with patch.object(self.discovery.ping_engine, 'icmp_ping') as mock_icmp:
            mock_icmp.return_value = mock_icmp_result

            result = self.discovery._discover_single_host(
                "192.168.1.1",
                PingType.AUTO,
                timing_profile
            )

            self.assertTrue(result.success)
            self.assertEqual(result.ping_type, PingType.ICMP)
            mock_icmp.assert_called_once()

    def test_discover_single_host_auto_tcp_fallback(self):
        """Test single host discovery with auto mode - TCP fallback."""
        timing_profile = self.discovery.get_timing_profile(AggressionLevel.NORMAL)

        # ICMP fails
        mock_icmp_result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=False,
            ping_type=PingType.ICMP
        )

        # TCP succeeds
        mock_tcp_result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.TCP
        )

        with patch.object(self.discovery.ping_engine, 'icmp_ping') as mock_icmp:
            with patch.object(self.discovery.ping_engine, 'tcp_ping') as mock_tcp:
                mock_icmp.return_value = mock_icmp_result
                mock_tcp.return_value = mock_tcp_result

                result = self.discovery._discover_single_host(
                    "192.168.1.1",
                    PingType.AUTO,
                    timing_profile
                )

                self.assertTrue(result.success)
                self.assertEqual(result.ping_type, PingType.TCP)
                mock_icmp.assert_called_once()
                mock_tcp.assert_called_once()

    def test_discover_single_host_icmp_only(self):
        """Test single host discovery with ICMP only."""
        timing_profile = self.discovery.get_timing_profile(AggressionLevel.NORMAL)

        mock_result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.ICMP
        )

        with patch.object(self.discovery.ping_engine, 'icmp_ping') as mock_icmp:
            with patch.object(self.discovery.ping_engine, 'tcp_ping') as mock_tcp:
                mock_icmp.return_value = mock_result

                result = self.discovery._discover_single_host(
                    "192.168.1.1",
                    PingType.ICMP,
                    timing_profile
                )

                self.assertTrue(result.success)
                mock_icmp.assert_called_once()
                mock_tcp.assert_not_called()

    def test_discover_single_host_tcp_only(self):
        """Test single host discovery with TCP only."""
        timing_profile = self.discovery.get_timing_profile(AggressionLevel.NORMAL)

        mock_result = PingResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            ping_type=PingType.TCP
        )

        with patch.object(self.discovery.ping_engine, 'tcp_ping') as mock_tcp:
            with patch.object(self.discovery.ping_engine, 'icmp_ping') as mock_icmp:
                mock_tcp.return_value = mock_result

                result = self.discovery._discover_single_host(
                    "192.168.1.1",
                    PingType.TCP,
                    timing_profile
                )

                self.assertTrue(result.success)
                mock_tcp.assert_called_once()
                mock_icmp.assert_not_called()

    def test_discover_single_host_exception_handling(self):
        """Test single host discovery with exception."""
        timing_profile = self.discovery.get_timing_profile(AggressionLevel.NORMAL)

        with patch.object(self.discovery.ping_engine, 'icmp_ping') as mock_icmp:
            mock_icmp.side_effect = Exception("Test exception")

            result = self.discovery._discover_single_host(
                "192.168.1.1",
                PingType.ICMP,
                timing_profile
            )

            self.assertFalse(result.success)
            self.assertIn("Test exception", result.error_message)

    @patch.object(ImprovedHostDiscovery, 'scan')
    def test_ping_sweep(self, mock_scan):
        """Test ping sweep functionality."""
        # Mock successful results
        mock_results = [
            PingResult(
                target="192.168.1.1",
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                success=True,
                ping_type=PingType.ICMP
            ),
            PingResult(
                target="192.168.1.2",
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                success=False,
                ping_type=PingType.ICMP
            )
        ]
        mock_scan.return_value = mock_results

        live_hosts = self.discovery.ping_sweep(
            "192.168.1.0/30",
            AggressionLevel.NORMAL,
            PingType.ICMP
        )

        # Should return only successful results
        self.assertEqual(len(live_hosts), 1)
        self.assertEqual(live_hosts[0].target, "192.168.1.1")
        self.assertTrue(live_hosts[0].success)

        # Verify scan was called with correct parameters
        mock_scan.assert_called_once_with(
            "192.168.1.0/30",
            aggression=AggressionLevel.NORMAL,
            ping_type=PingType.ICMP
        )


if __name__ == '__main__':
    unittest.main()