import time
from http.server import HTTPServer, BaseHTTPRequestHandler

class HTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # Temporary redirect, avoid browsers caching the 301 moved permanently address
        # and ensure the redirect is to this host
        # ip = self.connection.getsockname()[0]
        # host = f'[{ip}]' if ':' in ip else ip
        # self.send_response(302)
        # self.send_header('Content-type', 'text/html')
        # self.send_header('Location', f'https://{host}:8443')
        # self.end_headers()


        body = b"Hello, from server! (still http tho...)"
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main(ip = '', port = 80):
    server = create_server(ip, port)
    server.serve_forever()

def create_server(ip, port = 80):
    return HTTPServer((ip, port), HTTPHandler)

if __name__ == '__main__':
    main()