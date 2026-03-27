import ssl
import argparse
<<<<<<< Updated upstream
import socket
import json
from tabulate import tabulate


def run_scan(targets, server_host="127.0.0.1", server_port=9090, output_file=None):
    try:
        # 🔐 Create SSL context (skip verification for self-signed cert)
        context = ssl._create_unverified_context()

        # 🔌 Create TCP socket
        client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        # 🔐 Wrap socket with SSL
        client = context.wrap_socket(client, server_hostname=server_host)

         # 🔗 Connect to server
        client.connect((server_host, server_port))
        # 📤 Send targets to server
        request = ",".join(targets)
        client.sendall(request.encode())

        # 📥 Receive response from server
        response = b""
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            response += chunk

        client.close()

        # 🔄 Convert JSON string → Python object
        results = json.loads(response.decode())

        # 📊 Display results
        print("\n[+] Scan Results:\n")
        print(tabulate(results, headers="keys", tablefmt="grid"))

        # 💾 Save results (optional)
        if output_file:
            try:
                with open(output_file, "w") as f:
                    json.dump(results, f, indent=2)
                print(f"\n[+] Results saved to {output_file}")
            except Exception as e:
                print(f"[!] Failed to save file: {e}")

        return results

    except ConnectionRefusedError:
        print("[!] Error: Could not connect to server. Is server.py running?")
    except Exception as e:
        print(f"[!] Error: {e}")
=======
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
        futures = {
            executor.submit(scan_target, host, timeout): host
            for host in targets
        }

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
>>>>>>> Stashed changes


def main():
    parser = argparse.ArgumentParser(
<<<<<<< Updated upstream
        description="Web Server Fingerprinting Tool (Client)"
=======
        description="Web Server Fingerprinting Tool"
>>>>>>> Stashed changes
    )

    parser.add_argument(
        "targets",
        nargs="+",
<<<<<<< Updated upstream
        help="Target hostnames (e.g. google.com github.com)"
    )

    parser.add_argument(
        "--server",
        type=str,
        default="127.0.0.1",
        help="Server IP address (default: 127.0.0.1)"
    )

    parser.add_argument(
        "--port",
        type=int,
        default=9090,
        help="Server port (default: 9090)"
=======
        help="Target domains (example.com google.com)"
    )

    parser.add_argument(
        "--threads",
        type=int,
        default=5
    )

    parser.add_argument(
        "--timeout",
        type=int,
        default=5
>>>>>>> Stashed changes
    )

    parser.add_argument(
        "--output",
        type=str,
<<<<<<< Updated upstream
        default=None,
        help="Save results to JSON file"
    )

    args = parser.parse_args()

    run_scan(
        targets=args.targets,
        server_host=args.server,
        server_port=args.port,
        output_file=args.output
    )
=======
        default=None
    )

    args = parser.parse_args()
    run_scan(args.targets, args.threads, args.timeout, args.output)
>>>>>>> Stashed changes


if __name__ == "__main__":
    main()