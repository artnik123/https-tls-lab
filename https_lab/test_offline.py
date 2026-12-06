from io import BytesIO
from pathlib import Path
import ssl
from tempfile import TemporaryDirectory
import unittest

from https_lab.certs import generate
from https_lab.server import Handler, server_context


def handshake(client_context, peer_context):
    client_read, client_write = ssl.MemoryBIO(), ssl.MemoryBIO()
    server_read, server_write = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context.wrap_bio(client_read, client_write, server_hostname="localhost")
    server = peer_context.wrap_bio(server_read, server_write, server_side=True)
    pending = {client, server}
    for _ in range(20):
        for endpoint, source, destination in (
            (client, client_write, server_read),
            (server, server_write, client_read),
        ):
            if endpoint in pending:
                try:
                    endpoint.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                else:
                    pending.remove(endpoint)
            if source.pending:
                destination.write(source.read())
        if not pending:
            return client.version()
    raise AssertionError("TLS handshake did not complete")


class MemoryTLSChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.certs = Path(directory.name)
        generate(cls.certs)
        cls.trust = ssl.create_default_context(cafile=str(cls.certs / "root.pem"))

    def test_accepts_server_with_full_chain(self):
        self.assertIn(handshake(self.trust, server_context(self.certs, "full")), ("TLSv1.2", "TLSv1.3"))

    def test_rejects_chain_without_intermediate(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            handshake(self.trust, server_context(self.certs, "leaf"))


class QuietHandler(Handler):
    def log_message(self, *args):
        pass


class MemoryHTTPChecks(unittest.TestCase):
    def test_http_responses(self):
        for path, status, payload in (
            ("/health", b"200", b'{"status":"ok"}'),
            ("/unavailable", b"503", b'{"status":"unavailable"}'),
            ("/unknown", b"404", b'{"status":"not_found"}'),
        ):
            with self.subTest(path=path):
                handler = QuietHandler.__new__(QuietHandler)
                handler.path = path
                handler.requestline = f"GET {path} HTTP/1.1"
                handler.request_version = "HTTP/1.1"
                handler.wfile = BytesIO()
                handler.do_GET()
                headers, body = handler.wfile.getvalue().split(b"\r\n\r\n", 1)
                self.assertEqual(headers.splitlines()[0].split()[1], status)
                self.assertEqual(body, payload)
