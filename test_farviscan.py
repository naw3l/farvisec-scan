#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Simple test script for Farviscan functionality.
Tests basic components without running a full scan.
"""

import sys
import os
from pathlib import Path

# Set UTF-8 encoding for Windows
if sys.platform.startswith('win'):
    import codecs
    sys.stdout = codecs.getwriter('utf-8')(sys.stdout.buffer, 'strict')
    sys.stderr = codecs.getwriter('utf-8')(sys.stderr.buffer, 'strict')

# Add farviscan to path
farviscan_path = Path(__file__).parent / 'farviscan'
sys.path.insert(0, str(farviscan_path))

# Also add parent directory to allow absolute imports
parent_path = Path(__file__).parent
sys.path.insert(0, str(parent_path))

def test_imports():
    """Test that all modules can be imported."""
    print("Testing imports...")

    try:
        # Test core imports
        from farviscan.core import FarviscanEngine
        from farviscan.core.host_discovery import HostDiscovery
        from farviscan.core.port_scanner import PortScanner
        from farviscan.core.service_detection import ServiceDetection
        print("[+] Core modules imported successfully")

        # Test utils imports
        from farviscan.utils.config_parser import ConfigManager, FarviscanConfig
        from farviscan.utils.network_utils import NetworkUtils
        from farviscan.utils.output_formatter import OutputFormatter
        print("[+] Utils modules imported successfully")

        # Test modules imports
        from farviscan.modules.icmp_scanner import ICMPScanner
        from farviscan.modules.tcp_scanner import TCPScanner
        from farviscan.modules.udp_scanner import UDPScanner
        print("[+] Protocol modules imported successfully")

        return True

    except ImportError as e:
        print(f"[-] Import error: {e}")
        return False

def test_config():
    """Test configuration loading."""
    print("\nTesting configuration...")

    try:
        from farviscan.utils.config_parser import ConfigManager

        # Test default config
        config_manager = ConfigManager()
        config = config_manager.load_config()

        print(f"[+] Default timing: {config.default_timing}")
        print(f"[+] Default timeout: {config.default_timeout}")
        print(f"[+] Available profiles: {', '.join(config.profiles.keys())}")
        print(f"[+] Common ports count: {len(config.port_lists['common'])}")

        return True

    except Exception as e:
        print(f"[-] Configuration error: {e}")
        return False

def test_network_utils():
    """Test network utilities."""
    print("\nTesting network utilities...")

    try:
        from farviscan.utils.network_utils import NetworkUtils

        # Test IP validation
        assert NetworkUtils.validate_target("192.168.1.1") == True
        assert NetworkUtils.validate_target("192.168.1.0/24") == True
        assert NetworkUtils.validate_target("invalid@hostname!") == False
        print("[+] IP validation working")

        # Test hostname validation
        assert NetworkUtils.is_valid_hostname("example.com") == True
        assert NetworkUtils.is_valid_hostname("invalid@hostname.com") == False
        print("[+] Hostname validation working")

        # Test network expansion (small range)
        hosts = NetworkUtils.expand_target("192.168.1.1/31")
        assert len(hosts) == 2
        print(f"[+] Network expansion working: {len(hosts)} hosts")

        return True

    except Exception as e:
        print(f"[-] Network utils error: {e}")
        return False

def test_output_formatter():
    """Test output formatting."""
    print("\nTesting output formatter...")

    try:
        from farviscan.utils.output_formatter import OutputFormatter, ScanResults, HostResult, PortResult
        from datetime import datetime

        # Create test results
        port_result = PortResult(port=80, protocol='tcp', state='open', service='http')
        host_result = HostResult(ip='192.168.1.1', status='up', ports=[port_result])
        scan_results = ScanResults(
            target='192.168.1.1',
            start_time=datetime.now(),
            total_hosts=1,
            hosts_up=1,
            hosts_scanned=[host_result]
        )

        # Test formatters
        for fmt in ['console', 'json', 'csv', 'xml']:
            formatter = OutputFormatter(fmt)
            # Just test creation, not actual output
            print(f"[+] {fmt.upper()} formatter created")

        return True

    except Exception as e:
        print(f"[-] Output formatter error: {e}")
        return False

def test_basic_functionality():
    """Test basic scanner functionality without network access."""
    print("\nTesting basic scanner functionality...")

    try:
        from farviscan.core.host_discovery import HostDiscovery
        from farviscan.core.port_scanner import PortScanner
        from farviscan.core.service_detection import ServiceDetection
        from farviscan.utils.config_parser import FarviscanConfig

        # Create instances
        config = FarviscanConfig()
        host_discovery = HostDiscovery(config)
        port_scanner = PortScanner(config)
        service_detection = ServiceDetection(config)

        print("[+] Scanner modules instantiated successfully")

        # Test service detection database
        fingerprints = service_detection._load_service_fingerprints()
        assert len(fingerprints) > 0
        print(f"[+] Service fingerprint database loaded: {len(fingerprints)} patterns")

        # Test port scanner service mapping
        service_name = port_scanner.get_service_name(80)
        assert service_name == 'http'
        print(f"[+] Port service mapping working: port 80 -> {service_name}")

        return True

    except Exception as e:
        print(f"[-] Basic functionality error: {e}")
        return False

def main():
    """Run all tests."""
    print("Farviscan Basic Functionality Test")
    print("=" * 40)

    tests = [
        test_imports,
        test_config,
        test_network_utils,
        test_output_formatter,
        test_basic_functionality
    ]

    passed = 0
    total = len(tests)

    for test in tests:
        try:
            if test():
                passed += 1
        except Exception as e:
            print(f"[-] Test failed with exception: {e}")

    print("\n" + "=" * 40)
    print(f"Test Results: {passed}/{total} tests passed")

    if passed == total:
        print("[SUCCESS] All tests passed! Farviscan basic functionality is working.")
        return 0
    else:
        print("[FAILED] Some tests failed. Check the output above for details.")
        return 1

if __name__ == "__main__":
    sys.exit(main())