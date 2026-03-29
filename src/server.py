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
MAX_THREADS = 10

active_threads = []
lock = threading.Lock()


def handle_client(conn, addr):
    print(f"[+] Connected: {addr}")

    try:
        conn.settimeout(10)

        data = conn.recv(2048).decode().strip()
        if not data:
            return

        targets = data.split(",")
        results = []

        for host in targets:
            host = host.strip()

            try:
                scan = scan_target(host)
                raw = scan.get("raw_response", "")

                fingerprint = identify_server(raw)

                results.append({
                    "Host": scan.get("host", host),
                    "Protocol": scan.get("protocol", "Unknown"),
                    "Port": scan.get("port", "Unknown"),
                    "Server": fingerprint.get("server", "Unknown"),
                    "Version": fingerprint.get("version", "Unknown"),
                    "Status": fingerprint.get("status", "Unknown"),
                    "Accuracy": "High" if fingerprint.get("server") != "Unknown" else "Low"
                })

            except Exception as inner_error:
                results.append({
                    "Host": host,
                    "Error": str(inner_error)
                })

        response = json.dumps(results, indent=2)
        conn.sendall(response.encode())

    except Exception as e:
        print(f"[!] Error: {e}")
        try:
            conn.sendall(f"ERROR: {e}".encode())
        except:
            pass

    finally:
        conn.close()
        print(f"[-] Disconnected: {addr}")

        with lock:
            if threading.current_thread() in active_threads:
                active_threads.remove(threading.current_thread())


def start_server():
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

    # Disable weak TLS versions (viva point)
    context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1

    base_dir = os.path.dirname(os.path.dirname(__file__))

        cert_path = os.path.join(base_dir, "cert.pem")
        key_path = os.path.join(base_dir, "key.pem")

        context.load_cert_chain(certfile=cert_path, keyfile=key_path)

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    server_socket.bind((HOST, PORT))
    server_socket.listen(5)

    print(f"[*] Server listening on {HOST}:{PORT} (TLS Enabled)")

    while True:
        conn, addr = server_socket.accept()

        try:
            secure_conn = context.wrap_socket(conn, server_side=True)

            with lock:
                if len(active_threads) >= MAX_THREADS:
                    print("[!] Max threads reached, rejecting connection")
                    secure_conn.close()
                    continue

                thread = threading.Thread(
                    target=handle_client,
                    args=(secure_conn, addr),
                    daemon=True
                )

                active_threads.append(thread)

            thread.start()

        except ssl.SSLError as e:
            print(f"[!] SSL error: {e}")
            conn.close()


if __name__ == "__main__":
    start_server()