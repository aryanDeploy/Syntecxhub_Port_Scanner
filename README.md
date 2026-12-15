# Syntecxhub Port Scanner

A fast, multi-threaded **TCP port scanner** written in Python using only the standard library. Built as **Project 1** of the [Syntecxhub](https://www.linkedin.com/company/syntecxhub) Cyber Security internship.

> ⚠️ **Legal notice:** Only scan systems you own or have written permission to test. Unauthorized port scanning may be illegal. For safe practice use `127.0.0.1` (your own machine) or `scanme.nmap.org`.

---

## Features

- Scan a **single port**, a **range** (`1-1024`) or a **list** (`22,80,443`)
- **Multi-threaded** scanning with adjustable thread count
- Classifies every port as **OPEN / CLOSED / TIMEOUT / ERROR**
- Detects common service names (http, ssh, ftp, ...)
- Saves results to a **log file** with timestamps
- Handles errors: invalid hostname, invalid ports, network errors, `Ctrl+C`
- No external dependencies

## How it works

For each port the scanner performs a **TCP connect scan**: it tries a full TCP three-way handshake using Python's `socket` module.

| Result | Meaning |
|--------|---------|
| **OPEN** | Handshake succeeded, a service is listening |
| **CLOSED** | Host replied with a reset (RST), nothing is listening |
| **TIMEOUT** | No reply, port is likely filtered by a firewall |
| **ERROR** | Network problem, such as an unreachable host |

A `ThreadPoolExecutor` runs many port checks at the same time, which makes scanning much faster than checking ports one by one.

---

## Requirements

- Python **3.7 or newer**
- No extra libraries needed

Check your version:

```bash
python --version
```

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/Syntecxhub_Port_Scanner.git
cd Syntecxhub_Port_Scanner
```

No downloads or `pip install` needed.

---

## Usage

### Linux / macOS / Kali

```bash
python3 port_scanner.py <host> [options]
```

### Windows (Command Prompt or PowerShell)

```powershell
python port_scanner.py <host> [options]
```

If `python` is not recognized, try `py port_scanner.py <host> [options]`, or install Python from [python.org](https://www.python.org/downloads/) and tick **"Add Python to PATH"** during setup.

### Options

| Option | Description | Default |
|--------|-------------|---------|
| `host` | Target hostname or IP address (required) | - |
| `-p`, `--ports` | Port, range or comma-separated list | `1-1024` |
| `-t`, `--threads` | Number of threads | `100` |
| `--timeout` | Seconds to wait per port | `1.0` |
| `-l`, `--log` | Log file name | `scan_results.log` |
| `-v`, `--verbose` | Also show closed and timed-out ports | off |
| `-h`, `--help` | Show help | - |

### Examples

```bash
# Scan one port
python port_scanner.py 127.0.0.1 -p 80

# Scan a range
python port_scanner.py scanme.nmap.org -p 1-1024

# Scan specific ports and show all results
python port_scanner.py 127.0.0.1 -p 22,80,443,3306 -v

# Faster scan: more threads, shorter timeout
python port_scanner.py 192.168.1.1 -p 1-65535 -t 300 --timeout 0.5

# Custom log file
python port_scanner.py 127.0.0.1 -p 1-1000 -l my_scan.log
```

### Sample output

```
=======================================================
 Target : 127.0.0.1 (127.0.0.1)
 Ports  : 8760-8770 (11 ports)
 Threads: 100   Timeout: 0.5s
=======================================================
[+] Port 8765  OPEN     (unknown)
=======================================================
 Open: 1  Closed: 10  Timeout: 0  Errors: 0
 Open ports: [8765]
 Finished in 0.01s | log saved to scan_results.log
=======================================================
```

---

## Quick test (see an OPEN port yourself)

Open **two** terminals.

**Terminal 1**: start a simple web server:

```bash
python -m http.server 8000
```

**Terminal 2**: scan it:

```bash
python port_scanner.py 127.0.0.1 -p 8000
```

You should see port `8000` reported as **OPEN**.

---

## Project structure

```
Syntecxhub_Port_Scanner/
├── port_scanner.py   # main program
├── README.md         # this file
└── .gitignore
```

## Concepts learned

- Socket programming (`socket.connect`, timeouts, error codes)
- TCP three-way handshake and how open/closed/filtered ports behave
- Concurrency with threads (`concurrent.futures.ThreadPoolExecutor`)
- Command-line tools with `argparse`
- Logging and exception handling
- Ethical and legal use of security tools

## Limitations and future improvements

- TCP only (no UDP scanning)
- IPv4 only
- Full-connect scans are easy for firewalls and IDS to detect
- Ideas: banner grabbing, UDP scan, IPv6, export to JSON/CSV, progress bar

## Disclaimer

This tool is for **educational purposes only**. The author is not responsible for any misuse.

## Author

Aryan
Syntecxhub Cyber Security Internship, Project 1

- GitHub: [@aryanDeploy](https://github.com/aryanDeploy/))
- LinkedIn: https://www.linkedin.com/in/aryan-sharma-soc/
