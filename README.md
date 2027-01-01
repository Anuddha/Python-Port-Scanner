# Python TCP Port Scanner

A Python TCP connect port scanner that checks single or multiple hosts across specified ports, with built-in input validation and structured logging.

## Functionality

* **Target Options (`-H` / `-t`):** Scan a single host (`-H`) or a text file containing at least **3** IP addresses (`-t`). When both are supplied, `-t` takes precedence.
* **Port Scanning (`-p`):** Supports a single port or comma-separated ports (e.g., `-p 23,21`). Automatically removes duplicates and validates that ports are integers between `0` and `65535`.
* **Logging (`-L`):** Optional flag that appends scan results to a log file (creates one if missing) while still printing to the terminal.
* **Log Sectioning:** Archives earlier runs under `PREVIOUS ENTRIES` so only the latest run displays the `NEW RUN` header. The timestamped banner is written to the log file only.
* **Error Handling:** Logs missing target files, files with fewer than 3 IPs, and invalid/out-of-range ports along with the attempted target IP(s).

## Usage

```bash
python3 port_scanner.py (-H <target host> | -t <filename>) -p <target port> [-L <log file>]
```

*Running without required arguments displays the help menu and exits.*

## Main Outputs

**Terminal Output (Valid Scan):**
```text
[*] Scanning target: 192.168.1.10 (Ports: 23, 21)
[+] 192.168.1.10 | Port 23 is OPEN
[-] 192.168.1.10 | Port 21 is CLOSED
```

**Terminal Output (Error Example):**
```text
[!] Target IP(s) attempted: 192.168.1.10
[!] Error: Port number error. Ports must be between 0 and 65535 inclusive. Invalid port(s): 70000
```

**Log File Output (`-L`):**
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
