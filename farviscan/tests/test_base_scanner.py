"""
Unit tests for base scanner functionality.

Tests the core OOP infrastructure and base classes.
"""

import unittest
import time
import threading
from unittest.mock import Mock, patch

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from farviscan.core.base_scanner import (
    BaseScanner, ScannerType, ScanResult, TimingProfile, AggressionLevel,
    RateLimiter, ScannerFactory, ConcurrentScanner
)
from farviscan.utils.config_parser import FarviscanConfig


class MockScanner(BaseScanner):
    """Mock scanner for testing base functionality."""

    def __init__(self, config):
        """Initialize with HOST_DISCOVERY type."""
        super().__init__(config, ScannerType.HOST_DISCOVERY)

    def scan(self, target: str, **kwargs):
        """Mock scan implementation."""
        return ScanResult(
            target=target,
            scanner_type=self.scanner_type,
            timestamp=time.time(),
            success=True,
            response_time=10.0
        )


class TestScanResult(unittest.TestCase):
    """Test ScanResult class."""

    def test_scan_result_creation(self):
        """Test basic ScanResult creation."""
        result = ScanResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            response_time=15.0
        )

        self.assertEqual(result.target, "192.168.1.1")
        self.assertEqual(result.scanner_type, ScannerType.HOST_DISCOVERY)
        self.assertTrue(result.success)
        self.assertEqual(result.response_time, 15.0)
        self.assertIsNone(result.error_message)

    def test_scan_result_auto_timestamp(self):
        """Test automatic timestamp generation."""
        start_time = time.time()
        result = ScanResult(
            target="192.168.1.1",
            scanner_type=ScannerType.PORT_SCANNER,
            timestamp=None,  # Should auto-generate
            success=False,
            error_message="Test error"
        )

        self.assertIsNotNone(result.timestamp)
        self.assertGreaterEqual(result.timestamp, start_time)
        self.assertFalse(result.success)
        self.assertEqual(result.error_message, "Test error")


class TestTimingProfile(unittest.TestCase):
    """Test TimingProfile functionality."""

    def test_timing_profile_creation(self):
        """Test TimingProfile creation."""
        profile = TimingProfile(
            name="test",
            ping_timeout=2.0,
            ping_retries=3,
            ping_delay=1.0,
            connect_timeout=5.0,
            scan_delay=0.5,
            max_threads=10,
            rate_limit=5.0,
            description="Test profile"
        )

        self.assertEqual(profile.name, "test")
        self.assertEqual(profile.ping_timeout, 2.0)
        self.assertEqual(profile.ping_retries, 3)
        self.assertEqual(profile.max_threads, 10)
        self.assertEqual(profile.rate_limit, 5.0)


class TestBaseScanner(unittest.TestCase):
    """Test BaseScanner base class."""

    def setUp(self):
        """Set up test fixtures."""
        self.config = FarviscanConfig()
        self.scanner = MockScanner(self.config, ScannerType.HOST_DISCOVERY)

    def test_scanner_initialization(self):
        """Test scanner initialization."""
        self.assertEqual(self.scanner.scanner_type, ScannerType.HOST_DISCOVERY)
        self.assertIsInstance(self.scanner.config, FarviscanConfig)
        self.assertIsNotNone(self.scanner.logger)
        self.assertIsInstance(self.scanner._stats, dict)

    def test_timing_profiles_loaded(self):
        """Test that timing profiles are loaded."""
        profiles = self.scanner.timing_profiles
        self.assertEqual(len(profiles), 6)  # All aggression levels

        # Check specific profiles
        self.assertIn(AggressionLevel.PARANOID, profiles)
        self.assertIn(AggressionLevel.NORMAL, profiles)
        self.assertIn(AggressionLevel.INSANE, profiles)

        # Verify profile properties
        paranoid = profiles[AggressionLevel.PARANOID]
        self.assertEqual(paranoid.name, "paranoid")
        self.assertEqual(paranoid.max_threads, 1)
        self.assertEqual(paranoid.rate_limit, 0.1)

        insane = profiles[AggressionLevel.INSANE]
        self.assertEqual(insane.name, "insane")
        self.assertEqual(insane.max_threads, 100)
        self.assertEqual(insane.rate_limit, 200.0)

    def test_get_timing_profile_by_enum(self):
        """Test getting timing profile by enum."""
        profile = self.scanner.get_timing_profile(AggressionLevel.AGGRESSIVE)
        self.assertEqual(profile.name, "aggressive")
        self.assertEqual(profile.max_threads, 50)

    def test_get_timing_profile_by_string(self):
        """Test getting timing profile by string."""
        profile = self.scanner.get_timing_profile("polite")
        self.assertEqual(profile.name, "polite")
        self.assertEqual(profile.max_threads, 10)

    def test_get_timing_profile_invalid(self):
        """Test getting timing profile with invalid input."""
        profile = self.scanner.get_timing_profile("invalid")
        self.assertEqual(profile.name, "normal")  # Should default to normal

    def test_stats_initialization(self):
        """Test statistics initialization."""
        stats = self.scanner.get_stats()
        self.assertEqual(stats['total_scans'], 0)
        self.assertEqual(stats['successful_scans'], 0)
        self.assertEqual(stats['failed_scans'], 0)
        self.assertEqual(stats['success_rate'], 0.0)
        self.assertIn('uptime', stats)

    def test_update_stats_success(self):
        """Test updating statistics with successful result."""
        result = ScanResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            response_time=25.0
        )

        self.scanner.update_stats(result)
        stats = self.scanner.get_stats()

        self.assertEqual(stats['total_scans'], 1)
        self.assertEqual(stats['successful_scans'], 1)
        self.assertEqual(stats['failed_scans'], 0)
        self.assertEqual(stats['success_rate'], 1.0)
        self.assertEqual(stats['average_response_time'], 25.0)

    def test_update_stats_failure(self):
        """Test updating statistics with failed result."""
        result = ScanResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=False,
            error_message="Test error"
        )

        self.scanner.update_stats(result)
        stats = self.scanner.get_stats()

        self.assertEqual(stats['total_scans'], 1)
        self.assertEqual(stats['successful_scans'], 0)
        self.assertEqual(stats['failed_scans'], 1)
        self.assertEqual(stats['success_rate'], 0.0)

    def test_update_stats_multiple_results(self):
        """Test updating statistics with multiple results."""
        # Add successful result
        success_result = ScanResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            response_time=10.0
        )

        # Add failed result
        fail_result = ScanResult(
            target="192.168.1.2",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=False
        )

        # Add another successful result
        success_result2 = ScanResult(
            target="192.168.1.3",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            response_time=20.0
        )

        self.scanner.update_stats(success_result)
        self.scanner.update_stats(fail_result)
        self.scanner.update_stats(success_result2)

        stats = self.scanner.get_stats()
        self.assertEqual(stats['total_scans'], 3)
        self.assertEqual(stats['successful_scans'], 2)
        self.assertEqual(stats['failed_scans'], 1)
        self.assertEqual(stats['success_rate'], 2.0/3.0)
        self.assertEqual(stats['average_response_time'], 15.0)  # (10+20)/2

    def test_reset_stats(self):
        """Test resetting statistics."""
        # Add some stats
        result = ScanResult(
            target="192.168.1.1",
            scanner_type=ScannerType.HOST_DISCOVERY,
            timestamp=time.time(),
            success=True,
            response_time=10.0
        )
        self.scanner.update_stats(result)

        # Verify stats exist
        stats = self.scanner.get_stats()
        self.assertGreater(stats['total_scans'], 0)

        # Reset and verify
        self.scanner.reset_stats()
        stats = self.scanner.get_stats()
        self.assertEqual(stats['total_scans'], 0)
        self.assertEqual(stats['successful_scans'], 0)
        self.assertEqual(stats['failed_scans'], 0)

    def test_stats_thread_safety(self):
        """Test that statistics updates are thread-safe."""
        results = []
        for i in range(100):
            result = ScanResult(
                target=f"192.168.1.{i}",
                scanner_type=ScannerType.HOST_DISCOVERY,
                timestamp=time.time(),
                success=i % 2 == 0,  # Every other one succeeds
                response_time=float(i) if i % 2 == 0 else None
            )
            results.append(result)

        # Update stats concurrently
        def update_stats(result):
            self.scanner.update_stats(result)

        threads = []
        for result in results:
            thread = threading.Thread(target=update_stats, args=(result,))
            threads.append(thread)
            thread.start()

        for thread in threads:
            thread.join()

        # Verify final stats
        stats = self.scanner.get_stats()
        self.assertEqual(stats['total_scans'], 100)
        self.assertEqual(stats['successful_scans'], 50)
        self.assertEqual(stats['failed_scans'], 50)
        self.assertEqual(stats['success_rate'], 0.5)

    @patch('farviscan.utils.network_utils.NetworkUtils.validate_target')
    def test_validate_target(self, mock_validate):
        """Test target validation."""
        mock_validate.return_value = True
        result = self.scanner.validate_target("192.168.1.1")
        self.assertTrue(result)
        mock_validate.assert_called_once_with("192.168.1.1")

    def test_apply_rate_limit_zero(self):
        """Test rate limiting with zero rate (no limit)."""
        profile = TimingProfile(
            name="test", ping_timeout=1.0, ping_retries=1, ping_delay=0.0,
            connect_timeout=1.0, scan_delay=0.0, max_threads=10,
            rate_limit=0.0, description="Test"
        )

        start_time = time.time()
        self.scanner.apply_rate_limit(profile)
        end_time = time.time()

        # Should not add any significant delay
        self.assertLess(end_time - start_time, 0.01)

    def test_apply_rate_limit_with_limit(self):
        """Test rate limiting with actual limit."""
        profile = TimingProfile(
            name="test", ping_timeout=1.0, ping_retries=1, ping_delay=0.0,
            connect_timeout=1.0, scan_delay=0.0, max_threads=10,
            rate_limit=10.0, description="Test"  # 10 ops/sec = 0.1s delay
        )

        start_time = time.time()
        self.scanner.apply_rate_limit(profile)
        end_time = time.time()

        # Should add approximately 0.1 second delay
        self.assertGreaterEqual(end_time - start_time, 0.09)
        self.assertLess(end_time - start_time, 0.15)


class TestRateLimiter(unittest.TestCase):
    """Test RateLimiter functionality."""

    def test_rate_limiter_creation(self):
        """Test RateLimiter creation."""
        limiter = RateLimiter(10.0)  # 10 ops/sec
        self.assertEqual(limiter.max_rate, 10.0)
        self.assertEqual(limiter.min_interval, 0.1)

    def test_rate_limiter_zero_rate(self):
        """Test RateLimiter with zero rate (no limit)."""
        limiter = RateLimiter(0.0)
        self.assertEqual(limiter.max_rate, 0.0)
        self.assertEqual(limiter.min_interval, 0)

        # Should not add any delay
        start_time = time.time()
        limiter.acquire()
        end_time = time.time()
        self.assertLess(end_time - start_time, 0.01)

    def test_rate_limiter_timing(self):
        """Test RateLimiter timing enforcement."""
        limiter = RateLimiter(5.0)  # 5 ops/sec = 0.2s interval

        # First acquire should be immediate
        start_time = time.time()
        limiter.acquire()
        end_time = time.time()
        self.assertLess(end_time - start_time, 0.01)

        # Second acquire should wait
        start_time = time.time()
        limiter.acquire()
        end_time = time.time()
        self.assertGreaterEqual(end_time - start_time, 0.19)
        self.assertLess(end_time - start_time, 0.25)

    def test_rate_limiter_set_rate(self):
        """Test changing rate limit."""
        limiter = RateLimiter(10.0)
        self.assertEqual(limiter.min_interval, 0.1)

        limiter.set_rate(20.0)
        self.assertEqual(limiter.max_rate, 20.0)
        self.assertEqual(limiter.min_interval, 0.05)

    def test_rate_limiter_thread_safety(self):
        """Test RateLimiter thread safety."""
        limiter = RateLimiter(100.0)  # High rate to minimize delays
        acquire_times = []

        def acquire_and_record():
            start = time.time()
            limiter.acquire()
            end = time.time()
            acquire_times.append(end - start)

        # Create multiple threads
        threads = []
        for _ in range(10):
            thread = threading.Thread(target=acquire_and_record)
            threads.append(thread)
            thread.start()

        for thread in threads:
            thread.join()

        # All should complete without errors
        self.assertEqual(len(acquire_times), 10)


class TestScannerFactory(unittest.TestCase):
    """Test ScannerFactory functionality."""

    def test_register_scanner(self):
        """Test registering a scanner."""
        # Register mock scanner
        ScannerFactory.register_scanner(ScannerType.HOST_DISCOVERY, MockScanner)

        # Should be in available scanners
        available = ScannerFactory.get_available_scanners()
        self.assertIn(ScannerType.HOST_DISCOVERY, available)

    def test_create_scanner(self):
        """Test creating a scanner instance."""
        config = FarviscanConfig()

        # Register and create
        ScannerFactory.register_scanner(ScannerType.HOST_DISCOVERY, MockScanner)
        scanner = ScannerFactory.create_scanner(ScannerType.HOST_DISCOVERY, config)

        self.assertIsInstance(scanner, MockScanner)
        self.assertEqual(scanner.scanner_type, ScannerType.HOST_DISCOVERY)

    def test_create_scanner_unknown_type(self):
        """Test creating scanner with unknown type."""
        config = FarviscanConfig()

        with self.assertRaises(ValueError) as context:
            ScannerFactory.create_scanner(ScannerType.SERVICE_DETECTION, config)

        self.assertIn("Unknown scanner type", str(context.exception))


if __name__ == '__main__':
    unittest.main()