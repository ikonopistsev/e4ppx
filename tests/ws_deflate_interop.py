"""Exercise the actual WebSocket client against independent RFC 6455/7692 wire data."""
import base64
from contextlib import contextmanager
import hashlib
import random
import socket
import struct
import subprocess
import sys
import zlib

TAIL = b"\x00\x00\xff\xff"
SIZE_LIMIT = 16 * 1024 * 1024
PMCE = "permessage-deflate"


def deflate(data, compressor=None):
    if compressor is None:
        compressor = zlib.compressobj(wbits=-15)
    framed = compressor.compress(data) + compressor.flush(zlib.Z_SYNC_FLUSH)
    assert framed.endswith(TAIL)
    return framed[:-4]


def sample(seed, length):
    rng = random.Random(seed)
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return bytes(rng.choice(alphabet) for _ in range(length))


class Peer:
    def __init__(self, conn, reader):
        self.conn = conn
        self.reader = reader

    def send(self, opcode, data=b"", *, fin=True, compressed=False):
        first = opcode | (0x80 if fin else 0) | (0x40 if compressed else 0)
        size = len(data)
        if size < 126:
            length = bytes([size])
        elif size <= 65535:
            length = b"\x7e" + struct.pack("!H", size)
        else:
            length = b"\x7f" + struct.pack("!Q", size)
        self.conn.sendall(bytes([first]) + length + data)

    def read(self, opcode):
        first, second = self.reader.read(2)
        assert first & 0x0f == opcode and first & 0x30 == 0, (first, opcode)
        assert second & 0x80, "client frame must be masked"
        length = second & 0x7f
        if length == 126:
            length = struct.unpack("!H", self.reader.read(2))[0]
        elif length == 127:
            length = struct.unpack("!Q", self.reader.read(8))[0]
        assert length <= 2 * 1024 * 1024
        mask = self.reader.read(4)
        data = self.reader.read(length)
        assert len(data) == length
        return first, bytes(byte ^ mask[i % 4] for i, byte in enumerate(data))

    def text(self, expected, *, compressed, inflater=None):
        first, data = self.read(1)
        assert bool(first & 0x40) == compressed, "unexpected RSV1 on first data frame"
        while not first & 0x80:
            first, fragment = self.read(0)
            assert first & 0x40 == 0, "RSV1 must not be repeated on continuation"
            data += fragment
        if compressed:
            if inflater is None:
                inflater = zlib.decompressobj(-15)
            data = inflater.decompress(data + TAIL)
            assert not inflater.unused_data and not inflater.unconsumed_tail
        assert data == expected, "text changed in transit"

    def control(self, opcode):
        first, data = self.read(opcode)
        assert first == 0x80 | opcode and len(data) <= 125, "invalid control frame"
        return data


def upgrade(conn, reader, extension, expect_offer):
    assert reader.readline() == b"GET /compress HTTP/1.1\r\n"
    headers = {}
    while True:
        line = reader.readline(8192)
        if line == b"\r\n":
            break
        name, value = line.decode("ascii").split(":", 1)
        headers.setdefault(name.lower(), []).append(value.strip())
    assert headers["sec-websocket-protocol"] == ["interop.v1"]
    if expect_offer:
        offers = headers.get("sec-websocket-extensions", [])
        assert len(offers) == 1
        assert [p.strip() for p in offers[0].split(";")] == [PMCE, "client_no_context_takeover"], offers
    else:
        assert "sec-websocket-extensions" not in headers
    magic = headers["sec-websocket-key"][0] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    accept = base64.b64encode(hashlib.sha1(magic.encode("ascii")).digest()).decode("ascii")
    reply = ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             f"Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: interop.v1\r\n")
    if extension is not None:
        reply += f"Sec-WebSocket-Extensions: {extension}\r\n"
    conn.sendall((reply + "\r\n").encode("ascii"))


class Suite:
    def __init__(self, exe, backend):
        self.exe = exe
        self.backend = backend

    @contextmanager
    def connect(self, name, extension, *, offer=True, texts=0, reject=False, error=None):
        print(name, flush=True)
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.settimeout(5)
            url = f"ws://127.0.0.1:{listener.getsockname()[1]}/compress"
            child = subprocess.Popen([self.exe, url, "offer" if offer else "off"],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                conn, _ = listener.accept()
                with conn, conn.makefile("rb") as reader:
                    conn.settimeout(5)
                    upgrade(conn, reader, extension, self.backend and offer)
                    peer = Peer(conn, reader)
                    if not reject:
                        peer.text(b"opened", compressed=False)
                    yield peer
                    if reject:
                        try:
                            assert not reader.read(1), "data from rejected HTTP upgrade"
                        except (ConnectionResetError, ConnectionAbortedError):
                            pass
                    elif error is not None:
                        close = peer.control(8)
                        assert len(close) >= 2 and int.from_bytes(close[:2], "big") == error, (name, close, error)
                        try:
                            peer.send(8, close)
                        except ConnectionError:
                            pass
                    else:
                        peer.send(8, struct.pack("!H", 1000))
                        assert peer.control(8)[:2] == struct.pack("!H", 1000)
                stdout, stderr = child.communicate(timeout=6)
                assert child.returncode == 0, (name, stderr.decode(errors="replace"), stdout)
                assert stdout.split() == [b"0" if reject else b"1", str(texts).encode(), b"1"], (name, stdout)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()

    def fallback(self):
        for offer in [False, True]:
            with self.connect(f"plain fallback with offer={offer}", None, offer=offer, texts=1) as peer:
                peer.send(1, b"plain")
                peer.text(b"plain", compressed=False)
        with self.connect("extension not offered", PMCE, offer=False, reject=True):
            pass
        with self.connect("RSV1 without a negotiated extension", None, error=1002) as peer:
            peer.send(1, deflate(b"plain"), compressed=True)
        if not self.backend:
            with self.connect("opt-in cannot enable an unavailable backend", PMCE, reject=True):
                pass

    def negotiated(self):
        no_context = PMCE + "; client_no_context_takeover; server_no_context_takeover"
        with self.connect("no takeover, RFC Hello, fragments, PING and 64-bit length", no_context, texts=7) as peer:
            # Fixed vectors from RFC 7692 sections 7.2.3.1, 7.2.3.4 through 7.2.3.6.
            for wire, expected in (("f248cdc9c90700", b"Hello"), ("f348cdc9c9070000", b"Hello"),
                                   ("f24805000000ffffcac9c90700", b"Hello"), ("00", b"")):
                peer.send(1, bytes.fromhex(wire), compressed=True)
                peer.text(expected, compressed=True)
            peer.send(1, b"small uncompressed message")
            peer.text(b"small uncompressed message", compressed=True)
            utf8 = ("unicode \u20ac \U0001f600 " * 300).encode()
            encoded = deflate(utf8)
            split = len(encoded) // 2
            peer.send(1, encoded[:split], fin=False, compressed=True)
            peer.send(9, b"interleaved")
            assert peer.control(10) == b"interleaved"
            peer.send(0, encoded[split:])
            peer.text(utf8, compressed=True)
            data = sample(716, 140000)
            large = deflate(data)
            assert len(large) > 65535
            peer.send(1, large, compressed=True)
            peer.text(data, compressed=True)

        data = sample(22, 4096)
        compressor = zlib.compressobj(wbits=-15)
        first = deflate(data, compressor)
        second = deflate(data, compressor)
        try:
            zlib.decompressobj(-15).decompress(second + TAIL)
        except zlib.error:
            pass
        else:
            raise AssertionError("context-takeover fixture must depend on previous message")
        with self.connect("bare negotiation keeps inbound history around plain messages", PMCE, texts=3) as peer:
            inflater = zlib.decompressobj(-15)
            for raw, compressed, expected in [(first, True, data), (b"middle", False, b"middle"), (second, True, data)]:
                peer.send(1, raw, compressed=compressed)
                peer.text(expected, compressed=True, inflater=inflater)
        with self.connect("no server takeover resets dictionary", no_context, texts=1, error=1002) as peer:
            peer.send(1, first, compressed=True)
            peer.text(data, compressed=True)
            peer.send(1, second, compressed=True)
        for bits in (8, 15):
            with self.connect(f"server_max_window_bits={bits}", f"{PMCE}; server_max_window_bits={bits}",
                              texts=1) as peer:
                peer.send(1, deflate(b"A"), compressed=True)
                peer.text(b"A", compressed=True)

    def invalid(self):
        for extension in (PMCE + "; client_max_window_bits=12", PMCE + "; server_max_window_bits=16",
                          PMCE + "; client_no_context_takeover=1", PMCE + "; server_no_context_takeover; server_no_context_takeover",
                          PMCE + ", " + PMCE, "unknown"):
            with self.connect(f"invalid negotiation: {extension}", extension, reject=True):
                pass
        with self.connect("reserved DEFLATE block type", PMCE, error=1002) as peer:
            peer.send(1, b"\x07", compressed=True)
        with self.connect("invalid inflated UTF-8", PMCE, error=1007) as peer:
            peer.send(1, deflate(b"\xff"), compressed=True)
        with self.connect("RSV1 on control", PMCE, error=1002) as peer:
            peer.send(9, b"!", compressed=True)
        with self.connect("RSV1 on continuation", PMCE, error=1002) as peer:
            compressed = deflate(b"continuation")
            peer.send(1, compressed[:2], fin=False, compressed=True)
            peer.send(0, compressed[2:], compressed=True)
        with self.connect("exact inflated size limit accepted", PMCE, texts=1) as peer:
            peer.send(1, deflate(b"a" * SIZE_LIMIT), compressed=True)
            peer.text(f"bytes={SIZE_LIMIT}".encode(), compressed=False)
        with self.connect("one byte past inflated size limit", PMCE, error=1009) as peer:
            peer.send(1, deflate(b"a" * (SIZE_LIMIT + 1)), compressed=True)


if __name__ == "__main__":
    suite = Suite(sys.argv[1], sys.argv[2] == "enabled")
    suite.fallback()
    if suite.backend:
        suite.negotiated()
        suite.invalid()
