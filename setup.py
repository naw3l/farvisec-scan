#!/usr/bin/env python3
"""
Setup script for Farviscan Network Scanner.
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read README for long description
readme_path = Path(__file__).parent / "README.md"
if readme_path.exists():
    with open(readme_path, "r", encoding="utf-8") as f:
        long_description = f.read()
else:
    long_description = "A Python-based network scanning tool for authorized security testing."

# Read version from package
version = "1.0.0"

setup(
    name="farviscan",
    version=version,
    author="Farviscan Team",
    author_email="farviscan@example.com",
    description="Network Scanner for Authorized Security Testing",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/example/farviscan",
    packages=find_packages(),
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Intended Audience :: System Administrators",
        "License :: Free for non-commercial use",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Topic :: Security",
        "Topic :: System :: Networking :: Monitoring",
    ],
    python_requires=">=3.7",
    install_requires=[
        "PyYAML>=5.4.0",
    ],
    extras_require={
        "enhanced": [
            "scapy>=2.4.0",
            "python-nmap>=0.6.0",
            "netifaces>=0.11.0",
            "psutil>=5.8.0",
        ],
        "dev": [
            "pytest>=6.0.0",
            "pytest-cov>=2.10.0",
            "black>=21.0.0",
            "flake8>=3.8.0",
            "mypy>=0.812",
        ]
    },
    entry_points={
        "console_scripts": [
            "farviscan=farviscan.main:main",
        ],
    },
    include_package_data=True,
    package_data={
        "farviscan": ["config/*.yaml", "config/*.json"],
    },
    project_urls={
        "Bug Reports": "https://github.com/example/farviscan/issues",
        "Source": "https://github.com/example/farviscan",
        "Documentation": "https://farviscan.readthedocs.io/",
    },
)