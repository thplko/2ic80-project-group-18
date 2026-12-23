import argparse
import os
import threading
import time
import socket

import http_server
import https_server

port_http = 8080
port_https = 8443

cert_files = ['cert.pem', 'key.pem']

def main():
    missing = [
        file for file in cert_files if not os.path.exists(file)
    ]

    if missing:
        print(f"Missing certificate files: {missing}")
        print("""Self-sign a certificate and key, e.g. using OpenSSL:
        openssl req -x509 -newkey rsa:2048
          -keyout key.pem
          -out cert.pem
          -days 365
          -nodes
          -subj "/CN=localhost"
          -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
        """)
        return

    ip_addr = socket.gethostbyname(socket.gethostname())
    print(f"Starting HTTP server on {ip_addr}:{port_http}...")

    server_http = http_server.create_server(ip_addr, port_http)
    http_thread = threading.Thread(target=server_http.serve_forever)
    http_thread.start()
    print("HTTP server started!")

    print(f"Starting HTTPS server on {ip_addr}:{port_https}...")
    server_https = https_server.create_server(ip_addr, port_https)
    https_thread = threading.Thread(target=server_https.serve_forever)
    https_thread.start()
    print("HTTPS server started!")

    print("Press Ctrl+C to stop the servers")
    try:
        time.sleep(1)
    except KeyboardInterrupt:
        print("Stopping HTTP server...")
        server_http.shutdown()
        http_thread.join()

        print("Stopping HTTPS server...")
        server_https.shutdown()
        https_thread.join()
        print("Servers stopped.")

if __name__ == "__main__":
    main()