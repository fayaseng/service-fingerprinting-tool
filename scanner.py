import socket
import argparse
from concurrent.futures import ThreadPoolExecutor

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
}

def scan_port(host, port, timeout=1):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    result = sock.connect_ex((host, port))
    sock.close()
    return port if result == 0 else None

def grab_banner(host, port, timeout=1):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))

        if port in (80, 8080, 8000, 8888):
            request = f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"
            sock.send(request.encode())

        banner = sock.recv(1024).decode(errors="ignore").strip()
        sock.close()
        return banner if banner else ""
    except Exception:
        return ""

def identify_service(port, banner):
    banner_lower = banner.lower()
    if "ssh" in banner_lower:
        return "SSH"
    if "ftp" in banner_lower:
        return "FTP"
    if "http" in banner_lower:
        return "HTTP"
    if "smtp" in banner_lower:
        return "SMTP"
    return COMMON_PORTS.get(port, "Unknown")

def scan_range(host, start_port, end_port, max_threads=200):
    print(f"Scanning {host} from port {start_port} to {end_port}...")
    ports_to_scan = range(start_port, end_port + 1)
    open_ports = []

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        results = executor.map(lambda p: scan_port(host, p), ports_to_scan)
        for result in results:
            if result is not None:
                open_ports.append(result)

    print(f"\nScan complete. Found {len(open_ports)} open ports.\n")
    print(f"{'PORT':<8}{'SERVICE':<12}{'BANNER'}")
    print("-" * 70)

    for port in sorted(open_ports):
        banner = grab_banner(host, port)
        service = identify_service(port, banner)
        first_line = banner.splitlines()[0] if banner else "(no banner)"
        print(f"{port:<8}{service:<12}{first_line}")

def parse_port_range(port_range_str):
    start, end = port_range_str.split("-")
    return int(start), int(end)

def main():
    parser = argparse.ArgumentParser(description="Simple service fingerprinting tool")
    parser.add_argument("host", help="Target host to scan, e.g. 127.0.0.1")
    parser.add_argument("-p", "--ports", default="1-1024",
                         help="Port range to scan, e.g. 1-1000 (default: 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=200,
                         help="Number of concurrent threads (default: 200)")

    args = parser.parse_args()
    start_port, end_port = parse_port_range(args.ports)

    scan_range(args.host, start_port, end_port, max_threads=args.threads)

if __name__ == "__main__":
    main()
