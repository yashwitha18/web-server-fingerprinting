import ssl
import socket
import threading
import json
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from socket_engine import scan_target
from fingerprinter import identify_server

HOST = "0.0.0.0"
PORT = 9090
MAX_THREADS = 10   # for viva: max threads

def handle_client(conn, addr):
    print(f"[+] Connected: {addr}")

    try:
        data = conn.recv(2048).decode().strip()
        if not data:
            return

        targets = data.split(",")
        results = []

        for host in targets:
            try:
                scan = scan_target(host.strip())
                fingerprint = identify_server(scan.get("raw_response", ""))

                results.append({
                    "Host": scan.get("host", host),
                    "Protocol": scan.get("protocol", "HTTP"),
                    "Server": fingerprint.get("server", "Unknown"),
                    "Version": fingerprint.get("version", "Unknown"),
                    "Status": fingerprint.get("status", "Unknown")
                })

            except Exception as inner_error:
                results.append({
                    "Host": host,
                    "Error": str(inner_error)
                })

        response = json.dumps(results, indent=2)
        conn.sendall(response.encode())

    except Exception as e:
        try:
            conn.sendall(f"ERROR: {e}".encode())
        except:
            pass

    finally:
        conn.close()
        print(f"[-] Disconnected: {addr}")


def start_server():
    # TLS context (IMPORTANT for Wireshark TLS handshake)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    # Strong encryption (for explanation)
    context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1

    context.load_cert_chain(certfile="cert.pem", keyfile="key.pem")

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server_socket.bind((HOST, PORT))
    server_socket.listen(5)

    print(f"[*] Server listening on {HOST}:{PORT} (TLS Enabled)")

    active_threads = []

    while True:
        conn, addr = server_socket.accept()

        try:
            secure_conn = context.wrap_socket(conn, server_side=True)

            # Thread control
            if len(active_threads) >= MAX_THREADS:
                print("[!] Max threads reached, rejecting connection")
                secure_conn.close()
                continue

            thread = threading.Thread(
                target=handle_client,
                args=(secure_conn, addr)
            )

            thread.start()
            active_threads.append(thread)

        except ssl.SSLError as e:
            print(f"[!] SSL error: {e}")


if __name__ == "__main__":
    start_server()