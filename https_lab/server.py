import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        routes = {
            "/health": (200, b'{"status":"ok"}'),
            "/unavailable": (503, b'{"status":"unavailable"}'),
        }
        status, body = routes.get(self.path, (404, b'{"status":"not_found"}'))
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class TLSServer(ThreadingHTTPServer):
    def __init__(self, address, context):
        self.tls_context = context
        super().__init__(address, Handler)

    def process_request_thread(self, request, client_address):
        request.settimeout(5)
        try:
            connection = self.tls_context.wrap_socket(request, server_side=True)
        except OSError:
            request.close()
            return
        super().process_request_thread(connection, client_address)


def server_context(directory, mode):
    directory = Path(directory)
    certificate = "fullchain.pem" if mode == "full" else "server.pem"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(directory / certificate, directory / "server.key")
    return context


def make_server(host, port, directory, mode):
    return TLSServer((host, port), server_context(directory, mode))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--certs", default=".certs")
    parser.add_argument("--mode", choices=("full", "leaf"), default="full")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()
    with make_server(args.host, args.port, args.certs, args.mode) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
