import os
import threading

import http_server
import https_server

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

    print("Starting HTTP server...")

    server_http = http_server.create_server()
    http_thread = threading.Thread(target=server_http.serve_forever)
    http_thread.start()
    print("HTTP server started!")

    print("Starting HTTPS server...")
    server_https = https_server.create_server()
    https_thread = threading.Thread(target=server_https.serve_forever)
    https_thread.start()
    print("HTTPS server started!")

    print("Press Ctrl+C to stop the servers...")
    try:
        while True:
            pass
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