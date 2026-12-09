"""tools/faketls_probe.py against a local scripted FakeTLS server: one deadline
for the whole probe, and failures that name their stage and kind."""

import hashlib
import hmac
import importlib.util
import socket
import struct
import threading
import time
import unittest
from pathlib import Path

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:  # pragma: no cover - development dependency
    Cipher = None

SECRET = bytes(range(16))
DOMAIN = "probe.example"


def load_probe():
    path = Path(__file__).resolve().parents[2] / "tools" / "faketls_probe.py"
    spec = importlib.util.spec_from_file_location("faketls_probe", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def recv_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        part = conn.recv(size - len(data))
        if not part:
            raise ConnectionError("client closed")
        data += part
    return bytes(data)


def recv_record(conn):
    header = recv_exact(conn, 5)
    return header, recv_exact(conn, int.from_bytes(header[3:5], "big"))


def server_flight(client_hello, secret=SECRET):
    """ServerHello, CCS and one ApplicationData record, signed like mtdd."""
    server_hello = b"\x02\x00\x00\x56\x03\x03" + bytes(32) + b"\x20" + bytes(32) + b"\x13\x01\x00" + bytes(16)
    flight = bytearray(b"\x16\x03\x03" + struct.pack("!H", len(server_hello)) + server_hello)
    flight += b"\x14\x03\x03\x00\x01\x01"
    flight += b"\x17\x03\x03\x00\x40" + bytes(range(64))
    digest = hmac.digest(secret, client_hello[11:43] + bytes(flight), "sha256")
    flight[11:43] = digest
    return bytes(flight)


class Server:
    """Accepts one connection and runs `script(conn)` on it."""

    def __init__(self, script):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.script = script
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        try:
            conn, _ = self.listener.accept()
        except OSError:
            return
        with conn:
            try:
                self.script(conn)
            except (OSError, ConnectionError):
                pass

    def close(self):
        self.listener.close()
        self.thread.join(5)


def read_hello(conn):
    header, body = recv_record(conn)
    return header + body


def answer_res_pq(conn, secret=SECRET):
    """Reads the client's CCS and first ApplicationData record (obfuscated2
    header and req_pq_multi) and answers with res_pq carrying its nonce."""
    while True:
        header, body = recv_record(conn)
        if header[0] == 0x17:
            break
    nonce = body[:64]
    decryptor = Cipher(algorithms.AES(hashlib.sha256(nonce[8:40] + secret).digest()),
                       modes.CTR(nonce[40:56])).decryptor()
    decryptor.update(nonce)
    framed = decryptor.update(body[64:])
    request_nonce = framed[4 + 24:4 + 40]
    reversed_key_iv = nonce[8:56][::-1]
    encryptor = Cipher(algorithms.AES(hashlib.sha256(reversed_key_iv[:32] + secret).digest()),
                       modes.CTR(reversed_key_iv[32:])).encryptor()
    payload = bytes(8) + struct.pack("<QI", 1, 28) + struct.pack("<I", 0x05162463) + request_nonce + bytes(8)
    record = encryptor.update(struct.pack("<I", len(payload)) + payload)
    conn.sendall(b"\x17\x03\x03" + struct.pack("!H", len(record)) + record)
    time.sleep(0.2)


@unittest.skipIf(Cipher is None, "python cryptography is required")
class FakeTlsProbeTest(unittest.TestCase):
    def setUp(self):
        self.probe = load_probe()

    def serve(self, script):
        server = Server(script)
        self.addCleanup(server.close)
        return server.port

    def test_res_pq_with_stage_timings(self):
        def script(conn):
            conn.sendall(server_flight(read_hello(conn)))
            answer_res_pq(conn)

        result = self.probe.probe("127.0.0.1", self.serve(script), DOMAIN, SECRET, timeout=5)
        self.assertEqual(result["dc"], 2)
        self.assertLessEqual(result["connect_ms"], result["flight_ms"])
        self.assertLessEqual(result["flight_ms"], result["elapsed_ms"])

    def test_a_trickling_flight_cannot_stretch_the_deadline(self):
        # Every byte comes well within the timeout, the whole flight does not:
        # a per-recv timeout would wait for all of it (about 6 s here).
        def script(conn):
            for byte in server_flight(read_hello(conn)):
                conn.sendall(bytes([byte]))
                time.sleep(0.02)

        started = time.monotonic()
        with self.assertRaises(self.probe.ProbeError) as caught:
            self.probe.probe("127.0.0.1", self.serve(script), DOMAIN, SECRET, timeout=0.3)
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual((caught.exception.stage, caught.exception.kind), ("server_flight", "timeout"))

    def test_a_silent_res_pq_times_out_in_its_own_stage(self):
        def script(conn):
            conn.sendall(server_flight(read_hello(conn)))
            time.sleep(1.5)

        with self.assertRaises(self.probe.ProbeError) as caught:
            self.probe.probe("127.0.0.1", self.serve(script), DOMAIN, SECRET, timeout=0.5)
        self.assertEqual((caught.exception.stage, caught.exception.kind), ("res_pq", "timeout"))

    def test_close_auth_and_connect_failures_are_told_apart(self):
        def closes(conn):
            read_hello(conn)

        with self.assertRaises(self.probe.ProbeError) as caught:
            self.probe.probe("127.0.0.1", self.serve(closes), DOMAIN, SECRET, timeout=2)
        self.assertEqual((caught.exception.stage, caught.exception.kind), ("server_flight", "closed"))

        def wrong_key(conn):
            conn.sendall(server_flight(read_hello(conn), secret=bytes(16)))
            time.sleep(0.5)

        with self.assertRaises(self.probe.ProbeError) as caught:
            self.probe.probe("127.0.0.1", self.serve(wrong_key), DOMAIN, SECRET, timeout=2)
        self.assertEqual((caught.exception.stage, caught.exception.kind), ("server_flight", "auth"))

        unused = socket.socket()
        unused.bind(("127.0.0.1", 0))
        port = unused.getsockname()[1]
        unused.close()
        with self.assertRaises(self.probe.ProbeError) as caught:
            self.probe.probe("127.0.0.1", port, DOMAIN, SECRET, timeout=2)
        self.assertEqual((caught.exception.stage, caught.exception.kind), ("connect", "network"))
        # Still a RuntimeError for callers that catch that.
        self.assertIsInstance(caught.exception, RuntimeError)


if __name__ == "__main__":
    unittest.main()
