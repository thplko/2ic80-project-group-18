from http.server import HTTPServer, BaseHTTPRequestHandler

class HTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Temporary redirect, avoid browsers caching the 301 moved permanently address
        self.send_response(302)
        self.send_header('Content-type', 'text/html')
        self.send_header('Location', 'https://localhost:8443')
        self.end_headers()
        # self.wfile.write(b'Hello, world!')

def main():
    server = create_server()
    server.serve_forever()

def create_server():
    return HTTPServer(('', 8080), HTTPHandler)

if __name__ == '__main__':
    main()