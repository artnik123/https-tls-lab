from contextlib import ExitStack, contextmanager
import http.client
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

from https_lab.certs import generate
from https_lab.server import make_server


@contextmanager
def serving(directory, mode):
    with make_server("127.0.0.1", 0, directory, mode) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join(timeout=2)


class HTTPSChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        directory = Path(stack.enter_context(TemporaryDirectory()))
        generate(directory)
        cls.trust = ssl.create_default_context(cafile=str(directory / "root.pem"))
        cls.full = stack.enter_context(serving(directory, "full"))
        cls.leaf = stack.enter_context(serving(directory, "leaf"))

    def request(self, port, path="/health"):
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=self.trust, timeout=3)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_trusted_chain_and_healthy_service(self):
        self.assertEqual(self.request(self.full), (200, b'{"status":"ok"}'))

    def test_closed_port_fails_at_tcp(self):
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            with self.assertRaises(ConnectionRefusedError):
                self.request(reserved.getsockname()[1])

    def test_missing_intermediate_fails_at_tls(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.request(self.leaf)

    def test_http_503_arrives_after_successful_tls(self):
        self.assertEqual(self.request(self.full, "/unavailable"), (503, b'{"status":"unavailable"}'))

    def test_same_root_works_after_restoring_chain(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.request(self.leaf)
        self.assertEqual(self.request(self.full)[0], 200)
