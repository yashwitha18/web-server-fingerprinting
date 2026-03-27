import ssl
import argparse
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


def main():
    parser = argparse.ArgumentParser(
        description="Web Server Fingerprinting Tool (Client)"
    )

    parser.add_argument(
        "targets",
        nargs="+",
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
    )

    parser.add_argument(
        "--output",
        type=str,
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


if __name__ == "__main__":
    main()