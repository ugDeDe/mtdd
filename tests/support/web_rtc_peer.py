"""Optional independent peer for the WebGateway.WebRtc* carrier tests (modes: return, rebind, https)."""

import asyncio
import hashlib
import re
import struct
import sys

from aiohttp import ClientSession
from aiortc import RTCConfiguration, RTCPeerConnection, RTCSessionDescription
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HOST = "proxy.example.com"
STREAM = 5


def frame(kind, data=b""):
    return struct.pack("!B3sI", kind, STREAM.to_bytes(3, "big"), len(data)) + data


def batch(seq, ack, frames):
    return struct.pack("!BQQH", 1, seq, ack, 0) + frames


def position(seq):
    return struct.pack("!BQH", 2, seq, 0)


def framed(*messages):
    """v2 over HTTPS: messages behind their length (u32, big-endian)."""
    return b"".join(struct.pack("!I", len(message)) + message for message in messages)


def unframed(body):
    out, offset = [], 0
    while offset < len(body):
        (length,) = struct.unpack_from("!I", body, offset)
        out.append(body[offset + 4:offset + 4 + length])
        offset += 4 + length
    return out


class Stream:
    def __init__(self):
        secret = bytes(range(16))
        raw = bytearray(range(2, 66))
        raw[56:62] = b"\xdd\xdd\xdd\xdd\x02\x00"
        def cipher(seed):
            key = hashlib.sha256(seed[:32] + secret).digest()
            return Cipher(algorithms.AES(key), modes.CTR(seed[32:48]))

        self.out = cipher(bytes(raw[8:56])).encryptor()
        self.inc = cipher(bytes(raw[8:56][::-1])).decryptor()
        encrypted = self.out.update(bytes(raw))
        self.header = bytes(raw[:56]) + encrypted[56:]

    def data(self, payload):
        return self.out.update(struct.pack("<I", len(payload)) + payload)

    async def echo(self, receive, expected, seq, timeout=5):
        result = bytearray()
        self.progress = result
        async with asyncio.timeout(timeout):
            while len(result) < len(expected) + 4:
                body = await receive()
                if body[0] == 2:
                    continue
                _, incoming, _, padding = struct.unpack_from("!BQQH", body)
                assert incoming == seq + 1, (incoming, seq)
                seq = incoming
                self.seq = seq
                end = len(body) - padding
                offset = 19
                while offset < end:
                    kind, stream, length = struct.unpack_from("!B3sI", body, offset)
                    offset += 8
                    if kind == 2 and int.from_bytes(stream, "big") == STREAM:
                        if not result:
                            self.first = asyncio.get_running_loop().time()
                        result.extend(self.inc.update(body[offset:offset + length]))
                    offset += length
        assert bytes(result) == struct.pack("<I", len(expected)) + expected
        return seq


class Relay(asyncio.DatagramProtocol):
    """A NAT for the browser side: the peer talks to the relay, the relay to
    the server from an outbound socket that rebind() replaces."""

    def __init__(self, server, delay=0.0):
        self.server = server
        self.client = None
        self.outbound = None
        self.delay = delay  # seconds each way (the "speed" mode)

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.client = addr
        if self.outbound:
            outbound = self.outbound
            if self.delay:
                asyncio.get_running_loop().call_later(self.delay, outbound.sendto, data, self.server)
            else:
                outbound.sendto(data, self.server)

    async def rebind(self):
        loop = asyncio.get_running_loop()
        relay = self

        class Back(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if relay.client and relay.outbound is transport:
                    if relay.delay:
                        asyncio.get_running_loop().call_later(relay.delay, relay.transport.sendto, data, relay.client)
                    else:
                        relay.transport.sendto(data, relay.client)

        old = self.outbound
        transport, _ = await loop.create_datagram_endpoint(Back, local_addr=("127.0.0.1", 0))
        self.outbound = transport
        if old:
            old.close()


async def open_channel(http, base, token, seq, relay=None):
    """Signals, opens the DataChannel and makes it the carrier; returns the
    peer, the channel and its message queue."""
    peer = RTCPeerConnection(RTCConfiguration(iceServers=[]))
    channel = peer.createDataChannel("t", negotiated=True, id=0, ordered=True)
    opened = asyncio.Event()
    incoming = asyncio.Queue()
    channel.on("open", opened.set)
    channel.on("message", incoming.put_nowait)
    await peer.setLocalDescription(await peer.createOffer())
    auth = {"Authorization": f"Bearer {token}", "Content-Type": "application/sdp"}
    async with http.post(base + "rtc", data=peer.localDescription.sdp, headers=auth) as response:
        answer = await response.text()
        assert response.status == 200, (response.status, answer)
    candidates = re.findall(r"a=candidate:\d+ 1 UDP \d+ 127\.0\.0\.1 (\d+) typ host", answer)
    if relay:
        # One server port, reached only through the relay.
        relay.server = ("127.0.0.1", int(candidates[0]))
        local = relay.transport.get_extra_info("sockname")[1]
        answer = answer.replace(f"127.0.0.1 {candidates[0]} typ host", f"127.0.0.1 {local} typ host")
    await peer.setRemoteDescription(RTCSessionDescription(answer, "answer"))
    await asyncio.wait_for(opened.wait(), 6)
    channel.send(position(seq))
    assert await asyncio.wait_for(incoming.get(), 3) == position(0)
    channel.send(position(seq))
    return peer, channel, incoming, len(candidates)


async def test(port, token, mode):
    base = f"http://127.0.0.1:{port}/api/v1/"
    peers = []
    try:
        async with ClientSession(headers={"Host": HOST}) as http:
            socket = await http.ws_connect(base + "ws", protocols=[f"tproxy-v2.{token}.0", "tproxy-rtc.1"])
            async def read_ws():
                return await socket.receive_bytes()

            stream = Stream()
            warmup = b"w" * 1000
            await socket.send_bytes(batch(1, 0, frame(1) + frame(2, stream.header + stream.data(warmup))))
            seq = await stream.echo(read_ws, warmup, 0)
            up = 2

            if mode == "speed":
                # Big receive buffers on every test socket: Python cannot
                # drain a burst in time, and a drop here is not the server's.
                import socket as socket_module
                loop_ = asyncio.get_running_loop()
                original = loop_.create_datagram_endpoint

                async def roomy(*args, **kwargs):
                    transport, protocol = await original(*args, **kwargs)
                    sock = transport.get_extra_info("socket")
                    if sock is not None:
                        sock.setsockopt(socket_module.SOL_SOCKET, socket_module.SO_RCVBUF, 4 << 20)
                    return transport, protocol
                loop_.create_datagram_endpoint = roomy
                # Downlink rate over a 120 ms RTT path: what the SCTP buffer allows.
                loop = asyncio.get_running_loop()
                import os
                relay = Relay(None, float(os.environ.get("SPEED_DELAY", "0.06")))
                await loop.create_datagram_endpoint(lambda: relay, local_addr=("127.0.0.1", 0))
                await relay.rebind()
                peer, channel, incoming, _ = await open_channel(http, base, token, seq, relay)
                peers.append(peer)
                payload = b"s" * int(float(os.environ.get("SPEED_MB", "6")) * (1 << 20))
                start = loop.time()
                marks = []

                async def watch():
                    while True:
                        await asyncio.sleep(2)
                        marks.append((loop.time() - start, len(getattr(stream, "progress", b""))))
                watcher = asyncio.create_task(watch())
                stream.seq = seq

                async def acknowledge():
                    # As the bridge does: the server keeps what is unacknowledged.
                    while True:
                        await asyncio.sleep(0.05)
                        channel.send(position(stream.seq))
                acker = asyncio.create_task(acknowledge())
                blob = stream.data(payload)  # one MTProto-style message, sent in pieces
                for offset in range(0, len(blob), 48000):
                    channel.send(batch(up, seq, frame(2, blob[offset:offset + 48000])))
                    up += 1
                    while channel.bufferedAmount > (4 << 20):
                        await asyncio.sleep(0.01)
                try:
                    seq = await stream.echo(incoming.get, payload, seq, timeout=float(os.environ.get("SPEED_TIMEOUT", "120")))
                except TimeoutError:
                    print("progress", [f"{t:.1f}s:{n >> 10}K" for t, n in marks])
                    print(f"TIMEOUT echoed {len(stream.progress)} of {len(payload)} after {loop.time() - start:.1f}s,"
                          f" bufferedAmount {channel.bufferedAmount}")
                    raise
                elapsed = loop.time() - start
                down = loop.time() - stream.first
                print(f"OK speed {len(payload) / elapsed / 1e6:.2f} MB/s round trip,"
                      f" down {len(payload) / down / 1e6:.2f} MB/s, up {(stream.first - start):.1f}s")
                return

            if mode == "https":
                # The WebSocket goes and the session goes on over HTTPS (run
                # 1); a channel offered from there takes over and ends the
                # run; once the channel goes, run 2 carries on and says why.
                await socket.close()
                stream.seq = seq

                def https(run, extra=None):
                    headers = {"Authorization": f"Bearer {token}", "X-Carrier": f"v2.{run}", **(extra or {})}
                    queue = []

                    async def receive():
                        while not queue:
                            poll = {**headers, "X-Down-Ack": str(stream.seq)}
                            async with http.post(base + "down", headers=poll) as response:
                                assert response.status == 200, response.status
                                queue.extend(unframed(await response.read()))
                        return queue.pop(0)

                    async def send(message):
                        async with http.post(base + "up", data=framed(message), headers=headers) as response:
                            assert response.status == 200, response.status
                    return receive, send

                receive, send = https(1)
                payload = b"h" * 3000
                await send(batch(up, seq, frame(2, stream.data(payload))))
                up += 1
                seq = await stream.echo(receive, payload, seq)

                peer, channel, incoming, _ = await open_channel(http, base, token, seq)
                peers.append(peer)
                payload = b"c" * 20000
                channel.send(batch(up, seq, frame(2, stream.data(payload))))
                up += 1
                seq = await stream.echo(incoming.get, payload, seq)
                # Run 1 has ended: a late request of it is refused.
                late = {"Authorization": f"Bearer {token}", "X-Carrier": "v2.1", "X-Down-Ack": str(seq)}
                async with http.post(base + "down", headers=late) as response:
                    assert response.status == 404, response.status
                await peer.close()

                receive, send = https(2, {"X-Rtc-End": "dc_close.0"})
                payload = b"t" * 2000
                await send(batch(up, seq, frame(2, stream.data(payload))))
                up += 1
                seq = await stream.echo(receive, payload, seq)
                print("OK https")
                return

            if mode == "rebind":
                loop = asyncio.get_running_loop()
                relay = Relay(None)
                await loop.create_datagram_endpoint(lambda: relay, local_addr=("127.0.0.1", 0))
                await relay.rebind()
                peer, channel, incoming, _ = await open_channel(http, base, token, seq, relay)
                peers.append(peer)
                payload = b"r" * 20000
                channel.send(batch(up, seq, frame(2, stream.data(payload))))
                up += 1
                seq = await stream.echo(incoming.get, payload, seq)
                # The NAT gives the browser a new port: the server must follow
                # (consent checks reach it within CONSENT_INTERVAL * 1.2).
                await relay.rebind()
                payload = b"n" * 20000
                channel.send(batch(up, seq, frame(2, stream.data(payload))))
                up += 1
                seq = await stream.echo(incoming.get, payload, seq, timeout=15)
                print("OK rebind")
                return

            peer, channel, incoming, candidates = await open_channel(http, base, token, seq)
            peers.append(peer)
            assert candidates == 2, candidates
            payload = b"r" * 40000
            channel.send(batch(up, seq, frame(2, stream.data(payload))))
            up += 1
            seq = await stream.echo(incoming.get, payload, seq)
            await peer.close()
            await socket.close()

            socket = await http.ws_connect(base + "ws", protocols=[f"tproxy-v2.{token}.{seq}", "tproxy-rtc.1"])
            payload = b"b" * 1000
            await socket.send_bytes(batch(up, seq, frame(2, stream.data(payload))))
            up += 1
            seq = await stream.echo(read_ws, payload, seq)

            # Back to a channel: not at once (Retry-After), then without
            # spending an attempt.
            auth = {"Authorization": f"Bearer {token}", "Content-Type": "application/sdp"}
            async with http.post(base + "rtc", data="v=0", headers=auth) as response:
                assert response.status == 429, response.status
                wait = int(response.headers["Retry-After"])
                assert 1 <= wait <= 5, wait
            await asyncio.sleep(wait)
            peer, channel, incoming, _ = await open_channel(http, base, token, seq)
            peers.append(peer)
            payload = b"c" * 30000
            channel.send(batch(up, seq, frame(2, stream.data(payload))))
            up += 1
            seq = await stream.echo(incoming.get, payload, seq)
            print("OK return")
    finally:
        for peer in peers:
            await peer.close()


if __name__ == "__main__":
    asyncio.run(test(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "return"))
