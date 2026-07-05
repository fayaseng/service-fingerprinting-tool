# Service Fingerprinting Tool

A lightweight Python tool that scans a target host for open TCP ports, attempts to grab service banners, and identifies likely running services.

## ⚠️ Legal Notice
This tool is for **educational purposes and authorized testing only**. Only scan hosts you own or have explicit written permission to test. Unauthorized scanning of networks/systems may be illegal.

## Features
- Fast concurrent TCP port scanning (multi-threaded)
- Banner grabbing for open ports
- Basic service identification (via banner keywords and well-known ports)
- Simple command-line interface

## Requirements
- Python 3.8+
- No external dependencies (standard library only)

## Usage

\\\ash
python scanner.py <host> -p <start-end> -t <threads>
\\\

### Examples

Scan localhost, ports 1-1000:
\\\ash
python scanner.py 127.0.0.1 -p 1-1000
\\\

Scan with more threads for speed:
\\\ash
python scanner.py 127.0.0.1 -p 1-9000 -t 200
\\\

### Sample Output
\\\
PORT    SERVICE     BANNER
----------------------------------------------------------------
135     MS RPC      (no banner)
445     SMB         (no banner)
8080    HTTP        HTTP/1.0 200 OK
\\\

## How It Works
1. **Port scanning** - Attempts a TCP connection to each port in the given range using multiple threads for speed
2. **Banner grabbing** - For open ports, attempts to read data the service sends (or sends an HTTP request for web ports)
3. **Service identification** - Matches banner text against known keywords, falling back to a well-known port-to-service mapping

## Roadmap / Possible Improvements
- UDP scanning support
- OS fingerprinting
- JSON/CSV export of results
- Progress bar during scanning

## Author
Built as a learning project to understand networking, sockets, and concurrency in Python.
