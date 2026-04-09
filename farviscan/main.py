#!/usr/bin/env python3
"""
Farviscan - Network Scanner Tool
A Python-based network scanning tool for authorized security testing.

Author: Farviscan Team
License: Educational and Authorized Testing Use Only
"""

import sys
import argparse
import logging
from pathlib import Path
from typing import List, Optional

# Add the parent directory to Python path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

from farviscan.core.improved_scanner import FarviscanEngine
from farviscan.utils.config_parser import ConfigManager
from farviscan.utils.output_formatter import OutputFormatter
from farviscan.utils.network_utils import validate_target


def setup_logging(verbose: bool = False, log_file: Optional[str] = None) -> None:
    """Configure logging for the application."""
    level = logging.DEBUG if verbose else logging.INFO
    format_str = '%(asctime)s - %(name)s - %(levelname)s - %(message)s'

    handlers = [logging.StreamHandler(sys.stdout)]
    if log_file:
        handlers.append(logging.FileHandler(log_file))

    logging.basicConfig(
        level=level,
        format=format_str,
        handlers=handlers
    )


def parse_arguments() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description='Farviscan - Network Scanner for Authorized Security Testing',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s -t 192.168.1.0/24                    # Basic network scan
  %(prog)s -t 192.168.1.100 -p 1-1000          # Port range scan
  %(prog)s -t 192.168.1.0/24 -sV               # Service detection
  %(prog)s -t 192.168.1.0/24 -o results.json   # Export results
  %(prog)s --profile quick -t 192.168.1.0/24   # Use scan profile
        '''
    )

    # Target specification
    parser.add_argument(
        '-t', '--target',
        required=True,
        help='Target specification (IP, CIDR, hostname)'
    )

    # Port specification
    parser.add_argument(
        '-p', '--ports',
        default='common',
        help='Port specification (e.g., 80, 1-1000, common, all)'
    )

    # Scan techniques
    scan_group = parser.add_argument_group('Scan Techniques')
    scan_group.add_argument(
        '-sS', '--syn-scan',
        action='store_true',
        help='TCP SYN scan (requires root/admin)'
    )
    scan_group.add_argument(
        '-sT', '--tcp-connect',
        action='store_true',
        help='TCP connect scan (default)'
    )
    scan_group.add_argument(
        '-sU', '--udp-scan',
        action='store_true',
        help='UDP scan'
    )
    scan_group.add_argument(
        '-sP', '--ping-scan',
        action='store_true',
        help='Ping scan (host discovery only)'
    )

    # Service and OS detection
    detect_group = parser.add_argument_group('Detection')
    detect_group.add_argument(
        '-sV', '--service-version',
        action='store_true',
        help='Probe open ports to determine service/version info'
    )
    detect_group.add_argument(
        '-O', '--os-detection',
        action='store_true',
        help='Enable OS detection'
    )

    # Timing and performance
    timing_group = parser.add_argument_group('Timing and Performance')
    timing_group.add_argument(
        '--timing',
        choices=['paranoid', 'sneaky', 'polite', 'normal', 'aggressive', 'insane'],
        default='normal',
        help='Set timing template (default: normal)'
    )
    timing_group.add_argument(
        '--max-threads',
        type=int,
        default=100,
        help='Maximum number of concurrent threads (default: 100)'
    )
    timing_group.add_argument(
        '--timeout',
        type=float,
        default=3.0,
        help='Connection timeout in seconds (default: 3.0)'
    )

    # Output options
    output_group = parser.add_argument_group('Output')
    output_group.add_argument(
        '-o', '--output',
        help='Output filename'
    )
    output_group.add_argument(
        '--format',
        choices=['console', 'json', 'csv', 'xml'],
        default='console',
        help='Output format (default: console)'
    )
    output_group.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Increase verbosity'
    )
    output_group.add_argument(
        '--log-file',
        help='Log file path'
    )

    # Profiles and configuration
    config_group = parser.add_argument_group('Configuration')
    config_group.add_argument(
        '--profile',
        help='Use predefined scan profile'
    )
    config_group.add_argument(
        '--config',
        help='Configuration file path'
    )

    # Stealth options
    stealth_group = parser.add_argument_group('Stealth Options')
    stealth_group.add_argument(
        '--source-port',
        type=int,
        help='Use given source port number'
    )
    stealth_group.add_argument(
        '--randomize-hosts',
        action='store_true',
        help='Randomize target host order'
    )

    return parser.parse_args()


def validate_arguments(args: argparse.Namespace) -> bool:
    """Validate command line arguments."""
    # Validate target
    if not validate_target(args.target):
        logging.error(f"Invalid target specification: {args.target}")
        return False

    # Validate port range
    if args.ports and args.ports not in ['common', 'all']:
        if not _validate_port_spec(args.ports):
            logging.error(f"Invalid port specification: {args.ports}")
            return False

    # Validate threading limits
    if args.max_threads < 1 or args.max_threads > 1000:
        logging.error("Max threads must be between 1 and 1000")
        return False

    # Validate timeout
    if args.timeout <= 0:
        logging.error("Timeout must be positive")
        return False

    return True


def _validate_port_spec(port_spec: str) -> bool:
    """Validate port specification format."""
    try:
        if '-' in port_spec:
            start, end = port_spec.split('-', 1)
            start_port, end_port = int(start), int(end)
            return 1 <= start_port <= end_port <= 65535
        else:
            ports = [int(p.strip()) for p in port_spec.split(',')]
            return all(1 <= p <= 65535 for p in ports)
    except ValueError:
        return False


def main() -> int:
    """Main application entry point."""
    try:
        # Parse arguments
        args = parse_arguments()

        # Setup logging
        setup_logging(args.verbose, args.log_file)
        logger = logging.getLogger('farviscan')

        logger.info("Farviscan Network Scanner starting...")

        # Validate arguments
        if not validate_arguments(args):
            return 1

        # Load configuration
        config_manager = ConfigManager(args.config)
        config = config_manager.load_config()

        # Apply profile if specified
        if args.profile:
            if not config_manager.apply_profile(args.profile, args):
                logger.error(f"Profile '{args.profile}' not found")
                return 1

        # Initialize scanner engine
        scanner = FarviscanEngine(config, args)

        # Run the scan
        logger.info(f"Starting scan of target: {args.target}")
        results = scanner.scan(args.target)

        # Format and output results
        formatter = OutputFormatter(args.format)
        if args.output:
            formatter.save_to_file(results, args.output)
            logger.info(f"Results saved to: {args.output}")
        else:
            formatter.display_results(results)

        logger.info("Scan completed successfully")
        return 0

    except KeyboardInterrupt:
        logging.info("Scan interrupted by user")
        return 130
    except Exception as e:
        logging.error(f"Fatal error: {e}")
        if args.verbose if 'args' in locals() else False:
            logging.exception("Detailed error information:")
        return 1


if __name__ == '__main__':
    sys.exit(main())