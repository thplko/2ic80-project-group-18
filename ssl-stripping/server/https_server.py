from http.server import HTTPServer, BaseHTTPRequestHandler
import ssl

class HTTPSHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-type', 'text/html')
        self.end_headers()
        self.wfile.write(b'Hello, from HTTPS!')

def main(ip = '', port = 443):
    server = create_server(ip, port)
    server.serve_forever()

def create_server(ip, port = 443):
    server = HTTPServer((ip, port), HTTPSHandler)

    # Setup SSL
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('cert.pem', 'key.pem')
    server.socket = context.wrap_socket(server.socket, server_side=True)

    return server

if __name__ == '__main__':
    main()