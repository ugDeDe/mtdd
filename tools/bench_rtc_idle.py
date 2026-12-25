"""Opens one WebRTC DataChannel carrier per session token and keeps them all
idle, for WebGateway.BenchRtcIdleChannels (runtime_cases_web_gateway.cpp).

Usage: bench_rtc_idle.py PORT TOKENS_FILE HOLD_SECONDS
Prints "READY <n>" once every channel carries its session, then holds them
silent for HOLD_SECONDS and closes them. Needs aiortc and aiohttp.
"""

import asyncio
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tests" / "support"))

from aiohttp import ClientSession, TCPConnector  # noqa: E402
from web_rtc_peer import HOST, open_channel  # noqa: E402


async def one(http, base, token):
    # No relay stream: the channel alone is what the gateway's timer visits.
    socket = await http.ws_connect(base + "ws", protocols=[f"tproxy-v2.{token}.0", "tproxy-rtc.1"])
    peer, _, _, _ = await open_channel(http, base, token, 0)
    return peer, socket


async def main(port, tokens_file, hold):
    tokens = pathlib.Path(tokens_file).read_text().split()
    base = f"http://127.0.0.1:{port}/api/v1/"
    held = []
    # Each WebSocket holds its connection: no pool limit (aiohttp's is 100).
    async with ClientSession(headers={"Host": HOST}, connector=TCPConnector(limit=0)) as http:
        try:
            for start in range(0, len(tokens), 16):
                held += await asyncio.gather(*(one(http, base, t) for t in tokens[start:start + 16]))
            print(f"READY {len(held)}", flush=True)
            await asyncio.sleep(hold)
        finally:
            for peer, socket in held:
                await peer.close()
                await socket.close()
    print("DONE", flush=True)


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2], float(sys.argv[3])))
