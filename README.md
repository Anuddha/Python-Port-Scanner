# Python TCP Port Scanner

A custom Python TCP connect port scanner developed for **U19986 – Digital Forensics & Ethical Hacking (Assessment 1, Task 3)** at Canterbury Christ Church University (Saegis Campus).

It supports scanning single hosts or batch target files, multi-port evaluation, strict input validation, target-attributed error logging, and dynamic log file sectioning.

---

## Features

- **Single Host & Batch File Scanning:** Target a single IP/domain with `-H`, or load a list of hosts from a text file with `-t`. When `-t` is supplied, any `-H` argument is ignored.
- **Minimum Target Enforcement:** Ensures target files passed with `-t` contain at least **three** IP addresses.
- **Multi-Port Scanning & Deduplication:** Accepts a single port or comma-separated ports (e.g., `-p 23,21,80`), removes empty/duplicate entries while preserving order, and validates that all ports fall within the valid TCP range (`0`–`65535`).
- **Dual Terminal & File Logging (`-L`):** Outputs scan results to the terminal and appends them to a text log file (creating the file if it does not exist).
- **Dynamic Log Sectioning:** Automatically archives prior executions under a `PREVIOUS ENTRIES` section so that only the most recent execution carries the `NEW RUN` header.
- **File-Only Run Banner:** Writes the timestamped `NEW RUN` banner exclusively to the log file to keep terminal output clean.
- **Target-Attributed Error Logging:** Logs missing target files, insufficient IP counts, non-integer ports, and out-of-range ports—including the attempted target IP address(es)—to both the screen and the log file.

---

## Requirements

- **Python 3.x** (uses standard library modules only: `datetime`, `optparse`, `os`, `socket`, `sys`).
- No third-party packages are required.

---

## Usage

```bash
python3 port_scanner.py (-H <target host> | -t <target or filename>) -p <target port> [-L <log file name>]
```

### Command-Line Arguments

| Option | Required | Description |
| :--- | :--- | :--- |
| `-H <target host>` | Either `-H` or `-t` | Specify a single target IP address or hostname/domain. |
| `-t <filename>` | Either `-H` or `-t` | Specify a text file containing target IP addresses (one per line, minimum of 3). Takes precedence over `-H`. |
| `-p <target port>` | **Yes** | Specify a single port or comma-separated list of ports (`0`–`65535`), e.g., `80` or `23,21,80`. |
| `-L <log file name>` | No (Optional) | Specify a text file path to log scan activity. Created in the current working directory unless a relative/absolute path is given. |

Running the script without the mandatory options displays the usage prompt and help menu and exits.

---

## Examples

### 1. Show Usage / Help Prompt
```bash
python3 port_scanner.py
```

### 2. Scan a Single Host (Single Port)
```bash
python3 port_scanner.py -H 192.168.1.10 -p 80
```

### 3. Scan a Single Host (Multiple Ports with Logging)
```bash
python3 port_scanner.py -H 10.129.76.82 -p 23,21 -L scan_log.txt
```
**Terminal Output:**
```text
[*] Scanning target: 10.129.76.82 (Ports: 23, 21)
[+] 10.129.76.82 | Port 23 is OPEN
[-] 10.129.76.82 | Port 21 is CLOSED
```

### 4. Scan Multiple Targets from a File (with Logging)
Create a `targets.txt` file containing at least three private IP addresses (one per line):
```text
192.168.1.10
192.168.1.15
192.168.1.20
```
Run the scanner:
```bash
python3 port_scanner.py -t targets.txt -p 23,21 -L scan_log.txt
```

### 5. Erroneous Port Input Example
```bash
python3 port_scanner.py -H 192.168.1.10 -p 70000 -L scan_log.txt
```
**Terminal Output:**
```text
[!] Target IP(s) attempted: 192.168.1.10
[!] Error: Port number error. Ports must be between 0 and 65535 inclusive. Invalid port(s): 70000
```

---

## Log File Format

When `-L` is invoked across multiple runs, earlier `NEW RUN` headers are converted into section dividers under `PREVIOUS ENTRIES`, and the timestamped `NEW RUN` banner appears **only** at the top of the latest run inside the log file:

```text
############ PREVIOUS ENTRIES ############

---------------------------------
# Date: 09/11/2026 Time: 20:40:12 #
#################################

[*] Scanning target: 192.168.1.10 (Ports: 23, 21)
[-] 192.168.1.10 | Port 23 is CLOSED
[+] 192.168.1.10 | Port 21 is OPEN


############ NEW RUN ############
# Date: 09/11/2026 Time: 20:46:54 #
#################################

[*] Scanning target: 10.129.76.82 (Ports: 23, 21)
[+] 10.129.76.82 | Port 23 is OPEN
[-] 10.129.76.82 | Port 21 is CLOSED
```

---

## Testing Locally (Simulating 3 IP Addresses)

On Linux and macOS, the loopback range `127.0.0.0/8` routes locally, allowing you to test three distinct IPs without extra hardware:

1. Create `targets.txt`:
   ```text
   127.0.0.1
   127.0.0.2
   127.0.0.3
   ```
2. Start dummy listeners in separate terminals:
   ```bash
   python3 -m http.server 80 --bind 127.0.0.1
   nc -l 127.0.0.2 22
   nc -l 127.0.0.3 443
   ```
3. Run the scanner:
   ```bash
   python3 port_scanner.py -t targets.txt -p 22,80,443 -L scan_log.txt
   ```

---

## Ethical & Legal Notice

This tool was built strictly for **authorized security auditing and educational purposes**. Only execute port scans against networks and hosts for which you have explicit permission from the system owner.
