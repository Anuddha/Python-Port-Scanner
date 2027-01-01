#!/usr/bin/env python3
"""Custom TCP port scanner for authorized subnet security auditing.

Implements target resolution (-H/-t), minimum target count validation,
multi-port range checking, and structured audit logging (-L).
"""

from datetime import datetime
import optparse
import os
import socket
import sys


def log_output(message, log_file=None):
    """Print a message to terminal and append it to the log file if provided."""
    print(message)
    if log_file:
        try:
            with open(log_file, "a", encoding="utf-8") as f:
                f.write(message + "\n")
        except IOError as err:
            print(f"[!] Error writing to log file '{log_file}': {err}")


def write_log_banner(banner, log_file):
    """Write the run header banner directly to the log file only."""
    try:
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(banner + "\n")
    except IOError as err:
        print(f"[!] Error writing banner to log file '{log_file}': {err}")


def prepare_log_file(log_file):
    """Archive prior runs under 'PREVIOUS ENTRIES' before writing a new run."""
    if not os.path.exists(log_file):
        return

    try:
        with open(log_file, "r", encoding="utf-8") as f:
            content = f.read().strip()

        if not content:
            return

        # Replace earlier NEW RUN headers with section dividers.
        content = content.replace(
            "############ NEW RUN ############",
            "---------------------------------",
        )

        # Prepend the PREVIOUS ENTRIES header if not already present.
        if not content.startswith("############ PREVIOUS ENTRIES ############"):
            content = "############ PREVIOUS ENTRIES ############\n\n" + content

        with open(log_file, "w", encoding="utf-8") as f:
            f.write(content + "\n\n")

    except IOError as err:
        print(f"[!] Error preparing log file '{log_file}': {err}")


def scan_port(host, port, log_file=None):
    """Perform a TCP connect scan against a single host and port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)

        result = sock.connect_ex((host, port))
        if result == 0:
            msg = f"[+] {host} | Port {port} is OPEN"
        else:
            msg = f"[-] {host} | Port {port} is CLOSED"

        sock.close()
    except socket.gaierror:
        msg = f"[!] Could not resolve hostname/IP: {host}"
    except socket.error as err:
        msg = f"[!] Connection error on {host} (Port {port}) -> {err}"

    log_output(msg, log_file)


def main():
    """Parse CLI arguments, validate targets/ports, and execute port scans."""
    usage_msg = (
        "%prog (-H <target host> | -t <target or filename>) "
        "-p <target port> [-L <log file name>]"
    )
    parser = optparse.OptionParser(usage=usage_msg)

    parser.add_option(
        "-H", dest="tgtHost", type="string", help="specify target host IP/domain"
    )
    parser.add_option(
        "-t", dest="tgtFile", type="string", help="specify target file containing IP addresses"
    )
    parser.add_option(
        "-p", dest="tgtPort", type="string", help="specify target port(s), e.g., 80 or 23,21,80"
    )
    parser.add_option(
        "-L", dest="logFile", type="string", help="specify optional text log file name"
    )

    (options, _args) = parser.parse_args()

    # Display full usage and options menu and exit if mandatory options are missing.
    if (options.tgtHost is None and options.tgtFile is None) or (options.tgtPort is None):
        parser.print_help()
        sys.exit(0)

    log_file = options.logFile

    # Initialize log structure and write the timestamped NEW RUN banner to file only.
    if log_file:
        prepare_log_file(log_file)

        now = datetime.now()
        date_str = now.strftime("%d/%m/%Y")
        time_str = now.strftime("%H:%M:%S")

        banner = (
            "############ NEW RUN ############\n"
            f"# Date: {date_str} Time: {time_str} #\n"
            "#################################"
        )
        write_log_banner(banner, log_file)

    # Resolve target hosts (-t takes precedence over -H).
    targets = []
    if options.tgtFile:
        if os.path.exists(options.tgtFile):
            with open(options.tgtFile, "r", encoding="utf-8") as f:
                for line in f:
                    ip = line.strip()
                    if ip:
                        targets.append(ip)

            # Enforce a minimum of three IP addresses when using -t.
            if len(targets) < 3:
                err_msg = (
                    f"[!] Error: Target file '{options.tgtFile}' contains {len(targets)} IP address(es). "
                    "A minimum of three IP addresses is required to use the -t option."
                )
                log_output(err_msg, log_file)
                sys.exit(1)
        else:
            err_msg = f"[!] Error: Target file '{options.tgtFile}' not found."
            log_output(err_msg, log_file)
            sys.exit(1)
    elif options.tgtHost:
        targets.append(options.tgtHost)

    target_summary = ", ".join(targets) if targets else "Unknown Target"

    # Parse comma-separated ports, deduplicate in order, and validate range (0-65535).
    try:
        raw_ports = [p.strip() for p in options.tgtPort.split(",") if p.strip()]
        if not raw_ports:
            raise ValueError("No valid port numbers provided.")

        parsed_ports = [int(p) for p in raw_ports]
        invalid_ports = [p for p in parsed_ports if not 0 <= p <= 65535]

        if invalid_ports:
            invalid_str = ", ".join(map(str, invalid_ports))
            err_msg = (
                f"[!] Target IP(s) attempted: {target_summary}\n"
                f"[!] Error: Port number error. Ports must be between 0 and 65535 inclusive. "
                f"Invalid port(s): {invalid_str}"
            )
            log_output(err_msg, log_file)
            sys.exit(1)

        ports = list(dict.fromkeys(parsed_ports))

    except ValueError:
        err_msg = (
            f"[!] Target IP(s) attempted: {target_summary}\n"
            "[!] Error: Port number error. Port arguments must be integers separated by commas."
        )
        log_output(err_msg, log_file)
        sys.exit(1)

    port_list_str = ", ".join(map(str, ports))

    # Execute TCP port scans across all resolved targets and ports.
    for target in targets:
        log_output(f"\n[*] Scanning target: {target} (Ports: {port_list_str})", log_file)
        for port in ports:
            scan_port(target, port, log_file)


if __name__ == "__main__":
    main()
