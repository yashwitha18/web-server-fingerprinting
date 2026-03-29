import re
import json
import os

# 📂 Load signature database safely
SIG_FILE = os.path.join(
    os.path.dirname(__file__),
    "../signatures/server_signatures.json"
)

try:
    with open(SIG_FILE, "r") as f:
        SIGNATURES = json.load(f)
except Exception:
    SIGNATURES = {}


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


def extract_version_from_server(server_header):
    # Example: nginx/1.18.0 → (nginx, 1.18.0)
    if "/" in server_header:
        parts = server_header.split("/", 1)
        return parts[0], parts[1]

    return server_header, "Unknown"


def identify_server(raw_response):
    result = {
        "server": "Unknown",
        "version": "N/A",
        "status": "Not Identified",
        "confidence": "Low"
    }

    # ❌ Connection failed
    if not raw_response or raw_response.startswith("ERROR"):
        result["status"] = "Connection Failed"
        result["confidence"] = "Low"
        return result

    headers = extract_headers(raw_response)
    server_header = headers.get("server", "")
    full_text = raw_response

    # 🔍 Signature-based detection (HIGH accuracy)
    for pattern, server_name in SIGNATURES.items():
        match = re.search(pattern, full_text, re.IGNORECASE)

        if match:
            result["server"] = server_name

            # Extract version if available
            if match.lastindex:
                result["version"] = match.group(1)

            result["status"] = "Identified (Signature Match)"
            result["confidence"] = "High"
            return result

    # ⚡ X-Powered-By fallback (MEDIUM accuracy)
    if "x-powered-by" in headers:
        result["server"] = headers["x-powered-by"]
        result["status"] = "Partially Identified (X-Powered-By)"
        result["confidence"] = "Medium"
        return result

    # 🌐 Server header fallback (MEDIUM accuracy)
    if server_header:
        name, version = extract_version_from_server(server_header)

        result["server"] = name
        result["version"] = version
        result["status"] = "Partially Identified (Server Header)"
        result["confidence"] = "Medium"
        return result

    # ❌ Nothing detected
    result["status"] = "Unknown Service"
    result["confidence"] = "Low"

    return result


# 🔍 TEST BLOCK
if __name__ == "__main__":
    test_response = """HTTP/1.1 200 OK
Server: nginx/1.18.0
Date: Wed, 01 Jan 2025 00:00:00 GMT
Content-Type: text/html
"""

    print(identify_server(test_response))