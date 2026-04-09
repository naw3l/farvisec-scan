# Network Scanner Tool

A Python-based network scanning tool for authorized security testing, network discovery, and system administration tasks.

## Overview

This tool provides comprehensive network scanning capabilities using primarily native Python libraries, with optional external dependencies for enhanced functionality. It's designed for legitimate network analysis, penetration testing, and system administration purposes.

## Features

### Core Scanning Capabilities
- **Host Discovery**: Ping sweep to identify active hosts on network segments
- **Port Scanning**: TCP/UDP port scanning with various techniques
- **Service Detection**: Identify services running on discovered ports
- **OS Fingerprinting**: Basic operating system detection
- **Network Topology**: Map network structure and routing information

### Scanning Techniques
- **ICMP Ping Sweep**: Basic host discovery using ping
- **TCP Connect Scan**: Full TCP connection scanning
- **TCP SYN Scan**: Half-open scanning (requires raw sockets)
- **UDP Scan**: UDP port discovery
- **Banner Grabbing**: Service version detection

### Output Formats
- **Console Output**: Real-time scanning results
- **JSON Export**: Structured data for further analysis
- **CSV Reports**: Spreadsheet-compatible format
- **XML Output**: Standardized reporting format

## Technical Architecture

### Native Python Implementation
```
├── core/
│   ├── scanner.py          # Main scanning engine
│   ├── host_discovery.py   # Host discovery methods
│   ├── port_scanner.py     # Port scanning implementations
│   └── service_detection.py # Service fingerprinting
├── utils/
│   ├── network_utils.py    # Network helper functions
│   ├── output_formatter.py # Result formatting
│   └── config_parser.py    # Configuration handling
├── modules/
│   ├── icmp_scanner.py     # ICMP-based discovery
│   ├── tcp_scanner.py      # TCP scanning methods
│   └── udp_scanner.py      # UDP scanning methods
└── main.py                 # CLI interface
```

## Implementation Plan

### Phase 1: Core Infrastructure (Week 1)
- [ ] Set up project structure and configuration system
- [ ] Implement basic network utility functions
- [ ] Create command-line interface with argument parsing
- [ ] Add basic logging and error handling
- [ ] Implement IP address and CIDR notation parsing

### Phase 2: Host Discovery (Week 2)
- [ ] ICMP ping sweep implementation using native sockets
- [ ] ARP scanning for local network discovery
- [ ] TCP ping for firewall evasion
- [ ] Multi-threading for concurrent host checking
- [ ] Timeout and retry mechanisms

### Phase 3: Port Scanning (Week 3)
- [ ] TCP connect scan implementation
- [ ] TCP SYN scan using raw sockets
- [ ] UDP port scanning with proper timeout handling
- [ ] Port range specification and common port lists
- [ ] Scan timing and rate limiting

### Phase 4: Service Detection (Week 4)
- [ ] Banner grabbing for service identification
- [ ] Protocol-specific probes (HTTP, SSH, FTP, etc.)
- [ ] Service version detection patterns
- [ ] Basic OS fingerprinting using TCP stack analysis
- [ ] Custom probe definitions

### Phase 5: Advanced Features (Week 5)
- [ ] Stealth scanning techniques
- [ ] Fragmented packet support
- [ ] Decoy scanning implementation
- [ ] Custom packet crafting
- [ ] Advanced timing controls

### Phase 6: Output and Reporting (Week 6)
- [ ] Multiple output format support
- [ ] Result filtering and sorting
- [ ] Scan result comparison
- [ ] Report templates
- [ ] Integration APIs

## Dependencies

### Native Python (Primary)
```python
import socket          # Network communication
import subprocess      # System command execution
import threading       # Concurrent operations
import time           # Timing operations
import struct         # Binary data handling
import select         # I/O multiplexing
import argparse       # Command-line parsing
import json           # JSON output
import csv            # CSV output
import xml.etree.ElementTree  # XML output
import ipaddress      # IP address handling
import random         # Randomization
import logging        # Logging system
```

### Optional External Libraries
```python
# Enhanced capabilities (install only if needed)
import scapy          # Advanced packet crafting
import python-nmap    # Nmap integration
import netifaces      # Network interface info
import psutil         # System information
```

## Usage Examples

### Basic Network Scan
```bash
python network_scanner.py -t 192.168.1.0/24
```

### Port Range Scanning
```bash
python network_scanner.py -t 192.168.1.100 -p 1-1000
```

### Service Detection
```bash
python network_scanner.py -t 192.168.1.0/24 -sV
```

### Stealth Scan
```bash
python network_scanner.py -t 192.168.1.0/24 -sS --timing sneaky
```

### Export Results
```bash
python network_scanner.py -t 192.168.1.0/24 -o results.json
```

## Configuration

### Scan Profiles
```yaml
# config/profiles.yaml
profiles:
  quick:
    ports: "21-23,25,53,80,110,443,993,995"
    timing: "fast"
    max_threads: 100
  
  comprehensive:
    ports: "1-65535"
    timing: "normal"
    service_detection: true
    os_detection: true
```

### Custom Port Lists
```yaml
# config/ports.yaml
web_ports: [80, 443, 8080, 8443, 8000, 8001]
database_ports: [1433, 1521, 3306, 5432, 27017]
common_ports: [21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995]
```

## Security Considerations

### Ethical Usage
- **Authorization Required**: Only use on networks you own or have explicit permission to test
- **Legal Compliance**: Ensure compliance with local laws and regulations
- **Responsible Disclosure**: Report vulnerabilities through proper channels

### Technical Safety
- **Rate Limiting**: Implement delays to avoid overwhelming target systems
- **Stealth Options**: Minimize network noise when required
- **Error Handling**: Graceful handling of network errors and timeouts

## Advanced Features

### Evasion Techniques
- **Timing Attacks**: Variable delays between probes
- **Source Port Spoofing**: Use specific source ports
- **Fragmented Packets**: Split packets to evade detection
- **Decoy Scanning**: Use multiple source addresses

### Performance Optimization
- **Async I/O**: Non-blocking socket operations
- **Connection Pooling**: Reuse connections where possible
- **Intelligent Scanning**: Skip closed ports efficiently
- **Memory Management**: Efficient data structures for large scans

## Testing Strategy

### Unit Tests
```bash
python -m pytest tests/unit/
```

### Integration Tests
```bash
python -m pytest tests/integration/
```

### Performance Benchmarks
```bash
python benchmarks/scan_performance.py
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Implement changes with tests
4. Submit a pull request

## License

This tool is provided for educational and authorized security testing purposes only. Users are responsible for ensuring compliance with applicable laws and obtaining proper authorization before use.

## Roadmap

- [ ] Web-based dashboard interface
- [ ] Database integration for scan history
- [ ] Plugin system for custom modules
- [ ] Integration with vulnerability databases
- [ ] Automated reporting and alerting
- [ ] Mobile companion app

## Support

For questions, issues, or feature requests, please open an issue in the project repository.