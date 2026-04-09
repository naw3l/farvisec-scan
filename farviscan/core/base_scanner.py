"""
Base scanner classes and interfaces for Farviscan.

Provides abstract base classes and common functionality for all scanner types.
"""

import logging
import time
import threading
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional, Tuple, Union
from dataclasses import dataclass
from enum import Enum

from ..utils.config_parser import FarviscanConfig


class ScannerType(Enum):
    """Scanner types enumeration."""
    HOST_DISCOVERY = "host_discovery"
    PORT_SCANNER = "port_scanner"
    SERVICE_DETECTION = "service_detection"


class AggressionLevel(Enum):
    """Scanning aggressiveness levels (similar to nmap timing)."""
    PARANOID = 0    # T0: Very slow, stealthy
    SNEAKY = 1      # T1: Slow, stealthy
    POLITE = 2      # T2: Slow, less bandwidth and target machine resources
    NORMAL = 3      # T3: Default timing
    AGGRESSIVE = 4  # T4: Fast, assumes fast and reliable network
    INSANE = 5      # T5: Very fast, assumes very fast network


@dataclass
class TimingProfile:
    """Timing configuration profile."""
    name: str
    ping_timeout: float
    ping_retries: int
    ping_delay: float
    connect_timeout: float
    scan_delay: float
    max_threads: int
    rate_limit: float  # requests per second
    description: str


@dataclass
class ScanResult:
    """Base result class for all scan operations."""
    target: str
    scanner_type: ScannerType
    timestamp: float
    success: bool
    error_message: Optional[str] = None
    response_time: Optional[float] = None
    raw_data: Optional[Dict[str, Any]] = None

    def __post_init__(self):
        if not hasattr(self, 'timestamp') or self.timestamp is None:
            self.timestamp = time.time()


class BaseScanner(ABC):
    """Abstract base class for all scanner implementations."""

    def __init__(self, config: FarviscanConfig, scanner_type: ScannerType):
        """Initialize base scanner."""
        self.config = config
        self.scanner_type = scanner_type
        self.logger = logging.getLogger(f"{__name__}.{self.__class__.__name__}")
        self._stats_lock = threading.Lock()
        self._stats = self._initialize_stats()

        # Load timing profiles
        self.timing_profiles = self._load_timing_profiles()

    def _initialize_stats(self) -> Dict[str, Any]:
        """Initialize scanner statistics."""
        return {
            'total_scans': 0,
            'successful_scans': 0,
            'failed_scans': 0,
            'total_time': 0.0,
            'average_response_time': 0.0,
            'start_time': time.time()
        }

    def _load_timing_profiles(self) -> Dict[AggressionLevel, TimingProfile]:
        """Load timing profiles for different aggression levels."""
        return {
            AggressionLevel.PARANOID: TimingProfile(
                name="paranoid",
                ping_timeout=10.0,
                ping_retries=3,
                ping_delay=5.0,
                connect_timeout=15.0,
                scan_delay=1.0,
                max_threads=1,
                rate_limit=0.1,
                description="Extremely slow and stealthy"
            ),
            AggressionLevel.SNEAKY: TimingProfile(
                name="sneaky",
                ping_timeout=5.0,
                ping_retries=2,
                ping_delay=2.0,
                connect_timeout=10.0,
                scan_delay=0.5,
                max_threads=5,
                rate_limit=0.5,
                description="Slow and stealthy"
            ),
            AggressionLevel.POLITE: TimingProfile(
                name="polite",
                ping_timeout=3.0,
                ping_retries=2,
                ping_delay=1.0,
                connect_timeout=5.0,
                scan_delay=0.2,
                max_threads=10,
                rate_limit=2.0,
                description="Conservative resource usage"
            ),
            AggressionLevel.NORMAL: TimingProfile(
                name="normal",
                ping_timeout=2.0,
                ping_retries=1,
                ping_delay=0.1,
                connect_timeout=3.0,
                scan_delay=0.0,
                max_threads=25,
                rate_limit=10.0,
                description="Default balanced timing"
            ),
            AggressionLevel.AGGRESSIVE: TimingProfile(
                name="aggressive",
                ping_timeout=1.0,
                ping_retries=1,
                ping_delay=0.0,
                connect_timeout=1.5,
                scan_delay=0.0,
                max_threads=50,
                rate_limit=50.0,
                description="Fast scanning for reliable networks"
            ),
            AggressionLevel.INSANE: TimingProfile(
                name="insane",
                ping_timeout=0.5,
                ping_retries=0,
                ping_delay=0.0,
                connect_timeout=1.0,
                scan_delay=0.0,
                max_threads=100,
                rate_limit=200.0,
                description="Maximum speed, may overwhelm targets"
            )
        }

    @abstractmethod
    def scan(self, target: str, **kwargs) -> Union[ScanResult, List[ScanResult]]:
        """Abstract method for scanning implementation."""
        pass

    def get_timing_profile(self, aggression: Union[str, AggressionLevel]) -> TimingProfile:
        """Get timing profile for aggression level."""
        if isinstance(aggression, str):
            for level in AggressionLevel:
                if level.value == aggression or self.timing_profiles[level].name == aggression:
                    return self.timing_profiles[level]
            # Default to normal
            return self.timing_profiles[AggressionLevel.NORMAL]
        return self.timing_profiles[aggression]

    def update_stats(self, result: ScanResult):
        """Update scanner statistics thread-safely."""
        with self._stats_lock:
            self._stats['total_scans'] += 1
            if result.success:
                self._stats['successful_scans'] += 1
                if result.response_time:
                    # Update average response time
                    total_time = self._stats['total_time'] + result.response_time
                    self._stats['total_time'] = total_time
                    self._stats['average_response_time'] = total_time / self._stats['successful_scans']
            else:
                self._stats['failed_scans'] += 1

    def get_stats(self) -> Dict[str, Any]:
        """Get current scanner statistics."""
        with self._stats_lock:
            stats = self._stats.copy()
            stats['uptime'] = time.time() - stats['start_time']
            if stats['total_scans'] > 0:
                stats['success_rate'] = stats['successful_scans'] / stats['total_scans']
            else:
                stats['success_rate'] = 0.0
            return stats

    def reset_stats(self):
        """Reset scanner statistics."""
        with self._stats_lock:
            self._stats = self._initialize_stats()

    def validate_target(self, target: str) -> bool:
        """Validate target format."""
        from ..utils.network_utils import NetworkUtils
        return NetworkUtils.validate_target(target)

    def apply_rate_limit(self, timing_profile: TimingProfile):
        """Apply rate limiting based on timing profile."""
        if timing_profile.rate_limit > 0:
            delay = 1.0 / timing_profile.rate_limit
            time.sleep(delay)

    def log_scan_start(self, target: str, **kwargs):
        """Log scan start with details."""
        kwargs_str = ', '.join([f"{k}={v}" for k, v in kwargs.items()])
        self.logger.debug(f"Starting {self.scanner_type.value} scan: target={target}, {kwargs_str}")

    def log_scan_result(self, result: ScanResult):
        """Log scan result."""
        status = "SUCCESS" if result.success else "FAILED"
        response_info = f" ({result.response_time:.2f}ms)" if result.response_time else ""
        error_info = f" - {result.error_message}" if result.error_message else ""

        self.logger.debug(f"{self.scanner_type.value} {status}: {result.target}{response_info}{error_info}")


class RateLimiter:
    """Thread-safe rate limiter for controlling scan speed."""

    def __init__(self, max_rate: float):
        """
        Initialize rate limiter.

        Args:
            max_rate: Maximum operations per second
        """
        self.max_rate = max_rate
        self.min_interval = 1.0 / max_rate if max_rate > 0 else 0
        self.last_request = 0.0
        self.lock = threading.Lock()

    def acquire(self):
        """Wait if necessary to maintain rate limit."""
        with self.lock:
            if self.min_interval > 0:
                now = time.time()
                elapsed = now - self.last_request
                if elapsed < self.min_interval:
                    sleep_time = self.min_interval - elapsed
                    time.sleep(sleep_time)
                self.last_request = time.time()

    def set_rate(self, max_rate: float):
        """Update the rate limit."""
        with self.lock:
            self.max_rate = max_rate
            self.min_interval = 1.0 / max_rate if max_rate > 0 else 0


class ScannerFactory:
    """Factory class for creating scanner instances."""

    _scanners = {}

    @classmethod
    def register_scanner(cls, scanner_type: ScannerType, scanner_class):
        """Register a scanner class."""
        cls._scanners[scanner_type] = scanner_class

    @classmethod
    def create_scanner(cls, scanner_type: ScannerType, config: FarviscanConfig) -> BaseScanner:
        """Create scanner instance."""
        scanner_class = cls._scanners.get(scanner_type)
        if not scanner_class:
            raise ValueError(f"Unknown scanner type: {scanner_type}")
        return scanner_class(config)

    @classmethod
    def get_available_scanners(cls) -> List[ScannerType]:
        """Get list of available scanner types."""
        return list(cls._scanners.keys())


class ConcurrentScanner(BaseScanner):
    """Base class for scanners that support concurrent operations."""

    def __init__(self, config: FarviscanConfig, scanner_type: ScannerType):
        super().__init__(config, scanner_type)
        self.rate_limiter = None

    def setup_rate_limiter(self, timing_profile: TimingProfile):
        """Setup rate limiter for concurrent operations."""
        self.rate_limiter = RateLimiter(timing_profile.rate_limit)

    def scan_concurrent(self, targets: List[str], max_workers: int,
                       scan_function, **kwargs) -> List[ScanResult]:
        """Execute concurrent scans with rate limiting."""
        from concurrent.futures import ThreadPoolExecutor, as_completed

        results = []

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            # Submit all tasks
            future_to_target = {
                executor.submit(self._scan_with_rate_limit, scan_function, target, **kwargs): target
                for target in targets
            }

            # Collect results
            for future in as_completed(future_to_target):
                target = future_to_target[future]
                try:
                    result = future.result()
                    if result:
                        results.append(result)
                        self.update_stats(result)
                except Exception as e:
                    self.logger.error(f"Scan failed for {target}: {e}")
                    error_result = ScanResult(
                        target=target,
                        scanner_type=self.scanner_type,
                        timestamp=time.time(),
                        success=False,
                        error_message=str(e)
                    )
                    results.append(error_result)
                    self.update_stats(error_result)

        return results

    def _scan_with_rate_limit(self, scan_function, target: str, **kwargs) -> Optional[ScanResult]:
        """Execute scan with rate limiting."""
        if self.rate_limiter:
            self.rate_limiter.acquire()

        try:
            return scan_function(target, **kwargs)
        except Exception as e:
            return ScanResult(
                target=target,
                scanner_type=self.scanner_type,
                timestamp=time.time(),
                success=False,
                error_message=str(e)
            )