import socket
import ssl

<<<<<<< Updated upstream
=======

>>>>>>> Stashed changes
def grab_http_banner(host, port=80, timeout=5):
    try:
        request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.sendall(request.encode())
            response = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                response += chunk
        return response.decode(errors="replace")
    except socket.timeout:
        return "ERROR: Connection timed out"
    except ConnectionRefusedError:
        return "ERROR: Connection refused"
    except Exception as e:
        return f"ERROR: {e}"


def grab_https_banner(host, port=9090, timeout=5):
    try:
        request = f"HEAD / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        context = ssl.create_default_context()
<<<<<<< Updated upstream
=======

>>>>>>> Stashed changes
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                ssock.sendall(request.encode())
                response = b""
                while True:
                    chunk = ssock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
        return response.decode(errors="replace")
    except ssl.SSLError as e:
        return f"ERROR: SSL failed - {e}"
    except socket.timeout:
        return "ERROR: Connection timed out"
    except Exception as e:
        return f"ERROR: {e}"


def grab_ftp_banner(host, port=21, timeout=5):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            banner = sock.recv(1024)
        return banner.decode(errors="replace")
    except Exception as e:
        return f"ERROR: {e}"


def scan_target(host, timeout=5):
    result = {"host": host, "protocol": None, "raw_response": None}

    # Try HTTPS first
    https_resp = grab_https_banner(host, timeout=timeout)
    if not https_resp.startswith("ERROR"):
        result["protocol"] = "HTTPS"
        result["raw_response"] = https_resp
        return result

    # Fall back to HTTP
    http_resp = grab_http_banner(host, timeout=timeout)
    if not http_resp.startswith("ERROR"):
        result["protocol"] = "HTTP"
        result["raw_response"] = http_resp
        return result

    # Try FTP
    ftp_resp = grab_ftp_banner(host, timeout=timeout)
    if not ftp_resp.startswith("ERROR"):
        result["protocol"] = "FTP"
        result["raw_response"] = ftp_resp
        return result

    result["protocol"] = "NONE"
<<<<<<< Updated upstream
    result["raw_response"] = "ERROR: Could not connect on HTTP, HTTPS, or FTP"
    return result

if __name__ == "__main__":
    targets = ["example.com", "google.com"]

    for t in targets:
        result = scan_target(t)
        print(result)

=======
    result["raw_response"] = "ERROR: Could not connect"
    return result


# Optional test
if __name__ == "__main__":
    print(scan_target("example.com"))
>>>>>>> Stashed changes
