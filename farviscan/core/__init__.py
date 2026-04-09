"""
Farviscan core scanning engine package.
"""

from .improved_scanner import FarviscanEngine, ImprovedFarviscanEngine
from .improved_host_discovery import ImprovedHostDiscovery, PingEngine, PingType, PingResult
from .base_scanner import BaseScanner, ScannerType, ScanResult, AggressionLevel, TimingProfile

# Legacy imports for backward compatibility
from .host_discovery import HostDiscovery
from .port_scanner import PortScanner
from .service_detection import ServiceDetection

__all__ = [
    'FarviscanEngine',
    'ImprovedFarviscanEngine',
    'ImprovedHostDiscovery',
    'PingEngine',
    'PingType',
    'PingResult',
    'BaseScanner',
    'ScannerType',
    'ScanResult',
    'AggressionLevel',
    'TimingProfile',
    # Legacy
    'HostDiscovery',
    'PortScanner',
    'ServiceDetection'
]