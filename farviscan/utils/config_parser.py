"""
Configuration management for Farviscan.

Handles loading and parsing of configuration files, profiles, and default settings.
"""

import json
import logging
import yaml
from pathlib import Path
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, asdict


@dataclass
class ScanProfile:
    """Represents a scan profile configuration."""
    name: str
    description: str
    ports: str
    timing: str
    max_threads: int
    service_detection: bool = False
    os_detection: bool = False
    tcp_connect: bool = True
    syn_scan: bool = False
    udp_scan: bool = False
    ping_scan: bool = False
    timeout: float = 3.0


@dataclass
class FarviscanConfig:
    """Main configuration structure for Farviscan."""
    # Default scanning options
    default_timing: str = "normal"
    default_timeout: float = 3.0
    default_max_threads: int = 100
    default_ports: str = "common"

    # Network settings
    dns_timeout: float = 2.0
    icmp_timeout: float = 1.0
    max_retries: int = 3

    # Output settings
    default_output_format: str = "console"
    max_output_lines: int = 10000

    # Security settings
    require_root_for_syn: bool = True
    allow_privileged_ports: bool = False
    rate_limit_enabled: bool = True

    # Performance tuning
    socket_buffer_size: int = 8192
    connection_pool_size: int = 50

    # Profiles
    profiles: Dict[str, ScanProfile] = None

    # Port definitions
    port_lists: Dict[str, List[int]] = None

    def __post_init__(self):
        """Initialize default profiles and port lists if not provided."""
        if self.profiles is None:
            self.profiles = self._get_default_profiles()

        if self.port_lists is None:
            self.port_lists = self._get_default_port_lists()

    def _get_default_profiles(self) -> Dict[str, ScanProfile]:
        """Get default scan profiles."""
        return {
            'quick': ScanProfile(
                name='quick',
                description='Quick scan of common ports',
                ports='common',
                timing='fast',
                max_threads=100,
                service_detection=False,
                timeout=1.0
            ),
            'comprehensive': ScanProfile(
                name='comprehensive',
                description='Comprehensive scan with service detection',
                ports='1-65535',
                timing='normal',
                max_threads=50,
                service_detection=True,
                os_detection=True,
                timeout=5.0
            ),
            'stealth': ScanProfile(
                name='stealth',
                description='Stealth scan with slow timing',
                ports='common',
                timing='sneaky',
                max_threads=10,
                service_detection=True,
                timeout=10.0
            ),
            'web': ScanProfile(
                name='web',
                description='Web services focused scan',
                ports='web_ports',
                timing='normal',
                max_threads=50,
                service_detection=True,
                timeout=3.0
            )
        }

    def _get_default_port_lists(self) -> Dict[str, List[int]]:
        """Get default port lists."""
        return {
            'common': [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995, 1433, 3306, 3389, 5432, 5900],
            'web_ports': [80, 443, 8000, 8001, 8080, 8443, 8888, 9000, 9090],
            'database_ports': [1433, 1521, 3306, 5432, 27017, 6379, 11211],
            'mail_ports': [25, 110, 143, 465, 587, 993, 995],
            'remote_access': [22, 23, 3389, 5900, 5901, 5902],
            'top_100': [
                7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
                119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
                515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
                1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
                2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060,
                5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070,
                8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
                49153, 49154, 49155, 49156, 49157
            ]
        }


class ConfigManager:
    """Manages configuration loading and profile application."""

    def __init__(self, config_path: Optional[str] = None):
        """Initialize configuration manager."""
        self.logger = logging.getLogger(__name__)
        self.config_path = Path(config_path) if config_path else None
        self.config = FarviscanConfig()

    def load_config(self) -> FarviscanConfig:
        """Load configuration from file or use defaults."""
        if self.config_path and self.config_path.exists():
            try:
                return self._load_from_file(self.config_path)
            except Exception as e:
                self.logger.warning(f"Failed to load config from {self.config_path}: {e}")
                self.logger.info("Using default configuration")

        # Load default config files if they exist
        default_paths = [
            Path(__file__).parent.parent / 'config' / 'farviscan.yaml',
            Path(__file__).parent.parent / 'config' / 'farviscan.json',
            Path.home() / '.farviscan' / 'config.yaml',
            Path.home() / '.farviscan' / 'config.json'
        ]

        for path in default_paths:
            if path.exists():
                try:
                    self.config = self._load_from_file(path)
                    self.logger.info(f"Loaded configuration from {path}")
                    return self.config
                except Exception as e:
                    self.logger.debug(f"Failed to load {path}: {e}")

        self.logger.info("Using default configuration")
        return self.config

    def _load_from_file(self, path: Path) -> FarviscanConfig:
        """Load configuration from a specific file."""
        with open(path, 'r', encoding='utf-8') as f:
            if path.suffix.lower() in ['.yaml', '.yml']:
                data = yaml.safe_load(f)
            else:
                data = json.load(f)

        return self._dict_to_config(data)

    def _dict_to_config(self, data: Dict[str, Any]) -> FarviscanConfig:
        """Convert dictionary to FarviscanConfig object."""
        config = FarviscanConfig()

        # Update basic settings
        for key, value in data.items():
            if hasattr(config, key) and key not in ['profiles', 'port_lists']:
                setattr(config, key, value)

        # Handle profiles
        if 'profiles' in data:
            profiles = {}
            for name, profile_data in data['profiles'].items():
                profile_data['name'] = name
                profiles[name] = ScanProfile(**profile_data)
            config.profiles.update(profiles)

        # Handle port lists
        if 'port_lists' in data:
            config.port_lists.update(data['port_lists'])

        return config

    def apply_profile(self, profile_name: str, args) -> bool:
        """Apply a profile to command line arguments."""
        if profile_name not in self.config.profiles:
            return False

        profile = self.config.profiles[profile_name]

        # Apply profile settings to args if not explicitly set
        if not hasattr(args, '_profile_applied'):
            args.ports = profile.ports
            args.timing = profile.timing
            args.max_threads = profile.max_threads
            args.timeout = profile.timeout
            args.service_version = profile.service_detection
            args.os_detection = profile.os_detection
            args.tcp_connect = profile.tcp_connect
            args.syn_scan = profile.syn_scan
            args.udp_scan = profile.udp_scan
            args.ping_scan = profile.ping_scan
            args._profile_applied = True

        self.logger.info(f"Applied profile '{profile_name}': {profile.description}")
        return True

    def get_port_list(self, port_spec: str) -> List[int]:
        """Get port list from specification."""
        if port_spec in self.config.port_lists:
            return self.config.port_lists[port_spec]

        # Parse port specification
        try:
            if '-' in port_spec:
                start, end = map(int, port_spec.split('-', 1))
                return list(range(start, end + 1))
            elif ',' in port_spec:
                return [int(p.strip()) for p in port_spec.split(',')]
            else:
                return [int(port_spec)]
        except ValueError:
            self.logger.error(f"Invalid port specification: {port_spec}")
            return self.config.port_lists['common']

    def save_config(self, path: Optional[Path] = None) -> bool:
        """Save current configuration to file."""
        if path is None:
            path = self.config_path or Path.home() / '.farviscan' / 'config.yaml'

        try:
            path.parent.mkdir(parents=True, exist_ok=True)

            config_dict = asdict(self.config)
            # Convert ScanProfile objects to dictionaries
            config_dict['profiles'] = {
                name: asdict(profile) for name, profile in self.config.profiles.items()
            }

            with open(path, 'w', encoding='utf-8') as f:
                yaml.dump(config_dict, f, default_flow_style=False, sort_keys=True)

            self.logger.info(f"Configuration saved to {path}")
            return True

        except Exception as e:
            self.logger.error(f"Failed to save configuration: {e}")
            return False