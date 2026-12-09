"""Chromium smoke test using an HTTPS bridge in a loopback parent's iframe.

Modes: "iframe" (a channel next to the WebSocket, then back to a new
WebSocket) and "https" (new WebSockets fail after the first one: the bridge
goes on over HTTPS, offers a channel from there, and goes back to a new
HTTPS run when the channel ends)."""

import asyncio
import os
import socket
import ssl
import struct
import sys
import tempfile
from pathlib import Path

from aiohttp import ClientError, ClientSession, web
from web_rtc_peer import Stream, frame


async def forward(reader, writer, gateway):
    server, upstream = await asyncio.open_connection("127.0.0.1", gateway)

    async def copy(source, destination):
        while chunk := await source.read(65536):
            destination.write(chunk)
            await destination.drain()

    tasks = [asyncio.create_task(copy(reader, upstream)), asyncio.create_task(copy(server, writer))]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        upstream.close()
        writer.close()


async def exercise(http, webdriver, parent, bridge, mode):
    async def command(path, body=None):
        method = "POST" if body is not None else "GET"
        async with http.request(method, webdriver + path, json=body) as response:
            result = (await response.json())["value"]
            assert response.ok, result
            return result

    for _ in range(50):
        try:
            await command("/status")
            break
        except ClientError:
            await asyncio.sleep(.1)
    caps = {"browserName": "chrome", "acceptInsecureCerts": True, "goog:chromeOptions": {
        "args": ["--headless", "--disable-dev-shm-usage", "--no-proxy-server"],
    }}
    session = (await command("/session", {"capabilities": {"alwaysMatch": caps}}))["sessionId"]
    path = "/session/" + session

    async def js(script, *args, wait=False):
        suffix = "/execute/async" if wait else "/execute/sync"
        return await command(path + suffix, {"script": script, "args": args})

    await command(path + "/timeouts", {"script": 9000})
    await command(path + "/url", {"url": parent})
    assert await js("""
        const [bridge, done] = arguments;
        const iframe = window.bridgeFrame = document.createElement('iframe');
        iframe.sandbox = 'allow-scripts allow-same-origin';
        iframe.src = bridge;
        iframe.onload = () => done(true);
        document.body.append(iframe);
    """, bridge, wait=True)
    await command(path + "/frame", {"id": 0})
    await js("""
        window.sockets = [];
        window.blockSockets = false;  // new sockets go to a path the gateway hands to the site
        WebSocket = class extends WebSocket {
            constructor(url, ...args) {
                super(window.blockSockets ? url.replace('api/v1/ws', 'api/v1/blocked') : url, ...args);
                window.sockets.push(this);
            }
        };
        RTCPeerConnection = class extends RTCPeerConnection {
            constructor(...args) { super(...args); window.testPeer = this; }
        };
    """)
    await command(path + "/frame", {"id": None})
    hello = bytes.fromhex("100000000000000101")
    assert await js("""
        const [bridge, hello, done] = arguments;
        const channel = new MessageChannel();
        window.appPort = channel.port1;
        window.batches = [];
        appPort.onmessage = ({data}) => {
            if (data instanceof ArrayBuffer) {
                const bytes = new Uint8Array(data);
                if (bytes[0] === 0x11) done(true);
                else batches.push(...bytes);
            } else if (data.state === 'failed') done(false);
        };
        bridgeFrame.contentWindow.postMessage({t:'tproxy-init', v:1}, new URL(bridge).origin, [channel.port2]);
        appPort.postMessage(Uint8Array.from(hello).buffer);
    """, bridge, list(hello), wait=True)

    stream = Stream()

    async def echo(wire, expected):
        batches = await js("""
            const [wire, expected, done] = arguments;
            appPort.postMessage(Uint8Array.from(wire).buffer);
            const timer = setInterval(() => {
                let offset = 0, received = 0;
                const view = new DataView(Uint8Array.from(batches).buffer);
                while (offset + 8 <= view.byteLength) {
                    const size = view.getUint32(offset + 4);
                    if (offset + 8 + size > view.byteLength) break;
                    if (view.getUint32(offset) === 0x02000005) received += size;
                    offset += 8 + size;
                }
                if (received >= expected) {
                    clearInterval(timer); done(batches.splice(0, offset));
                }
            }, 25);
        """, list(wire), len(expected) + 4, wait=True)
        data, offset = bytearray(), 0
        wire = bytes(batches)
        while offset < len(wire):
            kind, stream_id, size = struct.unpack_from("!B3sI", wire, offset)
            offset += 8
            if kind == 2 and int.from_bytes(stream_id, "big") == 5:
                data.extend(stream.inc.update(wire[offset:offset + size]))
            offset += size
        assert data == struct.pack("<I", len(expected)) + expected

    warmup = b"w" * 1000
    await echo(frame(1) + frame(2, stream.header + stream.data(warmup)), warmup)
    await command(path + "/frame", {"id": 0})

    async def wait_for(expression):
        return await js(
            "const done = arguments[0]; const timer = setInterval(() => {"
            f"if ({expression}) {{ clearInterval(timer); done(true); }}"
            "}, 50);", wait=True,
        )

    if mode == "https":
        await js("window.blockSockets = true; sockets[0].close();")
        assert await wait_for("window.testPeer?.connectionState === 'connected'")
        assert await js("return sockets.length") == 4, "one socket that worked, three tries"
        await command(path + "/frame", {"id": None})
        payload = b"r" * 80000
        await echo(frame(2, stream.data(payload)), payload)
        await command(path + "/frame", {"id": 0})
        await js("window.testPeer.close();")
        await command(path + "/frame", {"id": None})
        payload = b"h" * 3000
        await echo(frame(2, stream.data(payload)), payload)
        await command(path + "/frame", {"id": 0})
        assert await js("return sockets.length") == 4, "back to HTTPS, not to a WebSocket"
        await command(path + "/frame", {"id": None})
        await js("appPort.postMessage({t:'close'});")
        async with http.delete(webdriver + path) as response:
            assert response.ok
        return

    assert await wait_for("window.testPeer?.connectionState === 'connected' && sockets[0]?.readyState === 3")
    await command(path + "/frame", {"id": None})
    payload = b"r" * 80000
    await echo(frame(2, stream.data(payload)), payload)
    await command(path + "/frame", {"id": 0})
    await js("window.testPeer.close();")
    assert await wait_for("sockets[1]?.readyState === 1")
    await command(path + "/frame", {"id": None})
    payload = b"b" * 1000
    await echo(frame(2, stream.data(payload)), payload)
    await js("appPort.postMessage({t:'close'});")
    async with http.delete(webdriver + path) as response:
        assert response.ok


async def main(gateway, tls_port, capability, mode):
    with tempfile.TemporaryDirectory() as temporary, socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        driver_port = reservation.getsockname()[1]
        reservation.close()
        cert, key = Path(temporary) / "cert.pem", Path(temporary) / "key.pem"
        certgen = await asyncio.create_subprocess_exec(
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", key, "-out", cert, stderr=asyncio.subprocess.PIPE,
        )
        _, error = await certgen.communicate()
        assert certgen.returncode == 0, error.decode()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        driver = await asyncio.create_subprocess_exec(
            os.environ.get("CHROMEDRIVER", "chromedriver"), f"--port={driver_port}",
            stdout=asyncio.subprocess.DEVNULL,
        )
        try:
            proxy = await asyncio.start_server(
                lambda reader, writer: forward(reader, writer, gateway), "127.0.0.1", tls_port, ssl=tls,
            )
            parent = web.Application()

            async def page(_request):
                return web.Response(text="<title>Loopback parent</title>", content_type="text/html")

            parent.router.add_get("/", page)
            runner = web.AppRunner(parent)
            await runner.setup()
            try:
                site = web.TCPSite(runner, "127.0.0.1", 0)
                await site.start()
                address, port = runner.addresses[0]
                async with proxy, ClientSession() as http, asyncio.timeout(25):
                    await exercise(http, f"http://127.0.0.1:{driver_port}", f"http://{address}:{port}",
                                   f"https://127.0.0.1:{tls_port}/?bridge={capability}", mode)
            finally:
                await runner.cleanup()
        finally:
            driver.terminate()
            await asyncio.wait_for(driver.wait(), 5)


if __name__ == "__main__":
    asyncio.run(main(int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else "iframe"))
