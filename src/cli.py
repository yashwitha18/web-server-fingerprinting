import ssl
import argparse
import socket
import json
from tabulate import tabulate


def run_scan(targets, server_host="127.0.0.1", server_port=9090, output_file=None):
    try:
        # 🔐 TLS context (accept self-signed certs)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        # 🔌 TCP socket
        client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        # 🔐 Wrap with TLS
        secure_client = context.wrap_socket(
            client_socket,
            server_hostname=server_host
        )

        # ⏱ Timeout (important)
        secure_client.settimeout(10)

        # 🔗 Connect to server
        secure_client.connect((server_host, server_port))
        print("[+] TLS connection established with server")

        # 📤 Send targets
        request = ",".join(targets)
        secure_client.sendall(request.encode())

        # 📥 Receive response
        response = b""
        while True:
            try:
                chunk = secure_client.recv(4096)
                if not chunk:
                    break
                response += chunk
            except socket.timeout:
                break

        secure_client.close()

        # 🔄 Parse JSON
        results = json.loads(response.decode())

        # 📊 Display results
        print("\n[+] Scan Results:\n")
        print(tabulate(results, headers="keys", tablefmt="grid"))

        # 💾 Save output (optional)
        if output_file:
            try:
                with open(output_file, "w") as f:
                    json.dump(results, f, indent=2)
                print(f"\n[+] Results saved to {output_file}")
            except Exception as e:
                print(f"[!] Failed to save file: {e}")

        return results

    except ConnectionRefusedError:
        print("[!] Error: Server not running")
    except ssl.SSLError as e:
        print(f"[!] TLS Error: {e}")
    except json.JSONDecodeError:
        print("[!] Error: Invalid response from server")
    except Exception as e:
        print(f"[!] Error: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Web Server Fingerprinting Tool (TLS Client)"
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
        help="Server IP (default: 127.0.0.1)"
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