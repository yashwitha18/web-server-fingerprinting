<<<<<<< Updated upstream
import re
import json
import os

# Load signature database
SIG_FILE = os.path.join(
    os.path.dirname(__file__),
    "../signatures/server_signatures.json"
)

with open(SIG_FILE, "r") as f:
    SIGNATURES = json.load(f)


def extract_headers(raw_response):
    headers = {}

    if not raw_response:
        return headers

    lines = raw_response.splitlines()

    for line in lines:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()

    return headers


def identify_server(raw_response):
    result = {
        "server": "Unknown",
        "version": "N/A",
        "status": "Not Identified"
    }

    # Case 1: Connection failed
    if not raw_response or raw_response.startswith("ERROR"):
        result["status"] = "Connection Failed"
        return result

    headers = extract_headers(raw_response)
    server_header = headers.get("server", "")
    full_text = raw_response

    # Case 2: Signature-based fingerprinting
    for pattern, server_name in SIGNATURES.items():
        match = re.search(pattern, full_text, re.IGNORECASE)

        if match:
            result["server"] = server_name

            # Extract version if available
            if match.lastindex:
                result["version"] = match.group(1)

            result["status"] = "Identified"
            return result

    # Case 3: X-Powered-By fallback
    if "x-powered-by" in headers:
        result["server"] = headers["x-powered-by"]
        result["status"] = "Partial (via X-Powered-By)"
        return result

    # Case 4: Server header fallback
    if server_header:
        result["server"] = server_header
        result["status"] = "Partial (Unknown Pattern)"
        return result

    return result


# 🔍 TEST BLOCK (very important for you)
if __name__ == "__main__":
    test_response = """HTTP/1.1 200 OK
Server: nginx/1.18.0
Date: Wed, 01 Jan 2025 00:00:00 GMT
Content-Type: text/html
"""

    print(identify_server(test_response))
=======
import re
import json
import os

# Load signature database
SIG_FILE = os.path.join(
    os.path.dirname(__file__),
    "../signatures/server_signatures.json"
)

with open(SIG_FILE, "r") as f:
    SIGNATURES = json.load(f)


def extract_headers(raw_response):
    headers = {}

    if not raw_response:
        return headers

    lines = raw_response.splitlines()

    for line in lines:
        if ":" in line:
            key, _, value = line.partition(":")
            headers[key.strip().lower()] = value.strip()

    return headers


def identify_server(raw_response):
    result = {
        "server": "Unknown",
        "version": "N/A",
        "status": "Not Identified"
    }

    # Case 1: Connection failed
    if not raw_response or raw_response.startswith("ERROR"):
        result["status"] = "Connection Failed"
        return result

    headers = extract_headers(raw_response)
    server_header = headers.get("server", "")
    full_text = raw_response

    # Case 2: Signature-based fingerprinting
    for pattern, server_name in SIGNATURES.items():
        match = re.search(pattern, full_text, re.IGNORECASE)

        if match:
            result["server"] = server_name

            # Extract version if available
            if match.lastindex:
                result["version"] = match.group(1)

            result["status"] = "Identified"
            return result

    # Case 3: X-Powered-By fallback
    if "x-powered-by" in headers:
        result["server"] = headers["x-powered-by"]
        result["status"] = "Partial (via X-Powered-By)"
        return result

    # Case 4: Server header fallback
    if server_header:
        result["server"] = server_header
        result["status"] = "Partial (Unknown Pattern)"
        return result

    return result


# 🔍 TEST BLOCK (very important for you)
if __name__ == "__main__":
    test_response = """HTTP/1.1 200 OK
Server: nginx/1.18.0
Date: Wed, 01 Jan 2025 00:00:00 GMT
Content-Type: text/html
"""

    print(identify_server(test_response))
>>>>>>> Stashed changes
