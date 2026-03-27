import socket
import threading
import json
import ssl

from socket_engine import scan_target
from fingerprinter import identify_server

HOST = "0.0.0.0"
PORT = 9090

def handle_client(conn, addr):
    print(f"[+] Connected: {addr}")

    try:
        data = conn.recv(1024).decode().strip()
        if not data:
            return

        targets = data.split(",")

        results = []

        for host in targets:
            scan = scan_target(host.strip())
            fingerprint = identify_server(scan["raw_response"])

            results.append({
                "Host": scan["host"],
                "Protocol": scan["protocol"],
                "Server": fingerprint["server"],
                "Version": fingerprint["version"],
                "Status": fingerprint["status"]
            })

        response = json.dumps(results)
        conn.sendall(response.encode())

    except Exception as e:
        conn.sendall(f"ERROR: {e}".encode())

    finally:
        conn.close()
        print(f"[-] Disconnected: {addr}")


def start_server():
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind((HOST, PORT))
    server_socket.listen(5)

    print(f"[*] Server listening on {HOST}:{PORT}")

    while True:
        conn, addr = server_socket.accept()

        thread = threading.Thread(target=handle_client, args=(conn, addr))
        thread.start()


if __name__ == "__main__":
    start_server()