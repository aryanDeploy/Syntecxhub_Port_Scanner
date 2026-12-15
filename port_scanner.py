#!/usr/bin/env python3
"""
Syntecxhub Project 1 - TCP Port Scanner

Features:
  * Scan a single host or a range of ports (or a list of ports)
  * Multi-threaded (ThreadPoolExecutor) for speed
  * Classifies each port: OPEN / CLOSED / TIMEOUT (filtered) / ERROR
  * Prints results and logs them to a file
  * Handles exceptions (bad hostname, Ctrl+C, network errors)

Only scan hosts you own or have permission to test.
Safe practice target: scanme.nmap.org

Examples:
  python port_scanner.py scanme.nmap.org -p 1-1024
  python port_scanner.py 127.0.0.1 -p 80
  python port_scanner.py 192.168.1.1 -p 22,80,443 -t 100 --timeout 1
"""

import argparse
import logging
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

OPEN, CLOSED, TIMEOUT, ERROR = "OPEN", "CLOSED", "TIMEOUT", "ERROR"


def setup_logging(logfile):
    """Log everything to a file (console output is done with print)."""
    logging.basicConfig(
        filename=logfile,
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
    )


def parse_ports(port_arg):
    """Turn '80', '20-100' or '22,80,443' (or a mix) into a sorted list of ints."""
    ports = set()
    for part in port_arg.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            start, end = int(start), int(end)
            if start > end:
                start, end = end, start
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    for p in ports:
        if not 1 <= p <= 65535:
            raise ValueError(f"Port {p} is out of range (1-65535)")
    return sorted(ports)


def scan_port(host, port, timeout):
    """Try a TCP connection to host:port and return (port, status, info)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))          # 3-way handshake succeeded
        try:
            service = socket.getservbyport(port, "tcp")
        except OSError:
            service = "unknown"
        return port, OPEN, service
    except ConnectionRefusedError:          # host replied with RST -> closed
        return port, CLOSED, ""
    except (socket.timeout, TimeoutError):  # no reply -> filtered / firewall
        return port, TIMEOUT, ""
    except OSError as exc:                  # unreachable network, etc.
        return port, ERROR, str(exc)
    finally:
        sock.close()


def run_scan(host, ports, threads, timeout, show_all):
    results = {OPEN: [], CLOSED: [], TIMEOUT: [], ERROR: []}

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(scan_port, host, p, timeout) for p in ports]
        try:
            for fut in as_completed(futures):
                port, status, info = fut.result()
                results[status].append(port)
                logging.info("%s:%d -> %s %s", host, port, status, info)
                if status == OPEN:
                    print(f"[+] Port {port:<5} OPEN     ({info})")
                elif show_all:
                    print(f"[-] Port {port:<5} {status:<8} {info}")
        except KeyboardInterrupt:
            print("\n[!] Scan interrupted by user. Cancelling remaining tasks...")
            for f in futures:
                f.cancel()
            logging.warning("Scan interrupted by user")
    return results


def main():
    parser = argparse.ArgumentParser(description="Simple multi-threaded TCP port scanner")
    parser.add_argument("host", help="Target hostname or IP address")
    parser.add_argument("-p", "--ports", default="1-1024",
                        help="Port, range or list, e.g. 80 | 1-1024 | 22,80,443 (default 1-1024)")
    parser.add_argument("-t", "--threads", type=int, default=100,
                        help="Number of worker threads (default 100)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Seconds to wait per port (default 1.0)")
    parser.add_argument("-l", "--log", default="scan_results.log",
                        help="Log file name (default scan_results.log)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Also print closed / timed-out ports")
    args = parser.parse_args()

    setup_logging(args.log)

    try:
        ports = parse_ports(args.ports)
    except ValueError as exc:
        print(f"[!] Invalid port specification: {exc}")
        sys.exit(1)

    try:
        ip = socket.gethostbyname(args.host)   # resolve hostname -> IP
    except socket.gaierror:
        print(f"[!] Could not resolve host: {args.host}")
        logging.error("Could not resolve host %s", args.host)
        sys.exit(1)

    start = datetime.now()
    print("=" * 55)
    print(f" Target : {args.host} ({ip})")
    print(f" Ports  : {ports[0]}-{ports[-1]} ({len(ports)} ports)")
    print(f" Threads: {args.threads}   Timeout: {args.timeout}s")
    print(f" Started: {start:%Y-%m-%d %H:%M:%S}")
    print("=" * 55)
    logging.info("Scan started on %s (%s), %d ports", args.host, ip, len(ports))

    t0 = time.time()
    results = run_scan(ip, ports, args.threads, args.timeout, args.verbose)
    elapsed = time.time() - t0

    print("=" * 55)
    print(f" Open: {len(results[OPEN])}  Closed: {len(results[CLOSED])}  "
          f"Timeout: {len(results[TIMEOUT])}  Errors: {len(results[ERROR])}")
    print(f" Open ports: {sorted(results[OPEN]) or 'none'}")
    print(f" Finished in {elapsed:.2f}s | log saved to {args.log}")
    print("=" * 55)
    logging.info("Scan finished in %.2fs. Open ports: %s", elapsed, sorted(results[OPEN]))


if __name__ == "__main__":
    main()
