# Internal Network Recon Automation Tool

A Python-based internal network reconnaissance tool that performs:

- Host discovery
- Multi-threaded port scanning
- Nmap deep scan (OS detection + service detection)
- JSON report generation

## Features

- Fast host discovery using threading
- Port scanning from 1–1024
- Nmap integration
- Structured JSON output

## Usage

```bash
python recon.py -t 192.168.1.0/24