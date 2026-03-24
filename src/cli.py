import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from tabulate import tabulate

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from socket_engine import scan_target
from fingerprinter import identify_server


def run_scan(targets, threads=5, timeout=5, output_file=None):
    results = []

    print(f"\n[*] Scanning {len(targets)} target(s) with {threads} thread(s)...\n")

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_target, host, timeout): host 
                   for host in targets}
        for future in as_completed(futures):
            scan = future.result()
            fingerprint = identify_server(scan["raw_response"])
            results.append({
                "Host": scan["host"],
                "Protocol": scan["protocol"],
                "Server": fingerprint["server"],
                "Version": fingerprint["version"],
                "Status": fingerprint["status"]
            })

    print(tabulate(results, headers="keys", tablefmt="grid"))

    if output_file:
        with open(output_file, "w") as f:
            json.dump(results, f, indent=2)
        print(f"\n[+] Results saved to {output_file}")

    return results


def main():
    parser = argparse.ArgumentParser(
        description="Web Server Fingerprinting Tool"
    )
    parser.add_argument(
        "targets", nargs="+", 
        help="Target hostnames or IPs"
    )
    parser.add_argument(
        "--threads", type=int, default=5
    )
    parser.add_argument(
        "--timeout", type=int, default=5
    )
    parser.add_argument(
        "--output", type=str, default=None
    )

    args = parser.parse_args()
    run_scan(args.targets, args.threads, args.timeout, args.output)


if __name__ == "__main__":
    main()