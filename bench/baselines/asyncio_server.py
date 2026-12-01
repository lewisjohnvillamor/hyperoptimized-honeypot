#!/usr/bin/env python3
"""Baseline: stock Python asyncio doing the same job as the observer."""
import asyncio, sys, time
RESP = b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
METHODS = (b"GET ", b"POST ", b"HEAD ", b"OPTIONS ")
async def handle(r, w):
    try:
        data = await asyncio.wait_for(r.read(1024), 5)
        if data:
            http = data.startswith(METHODS)
            ip, port = w.get_extra_info("peername")[:2]
            line = data.split(b"\r\n", 1)[0][:256] if http else b"-"
            log.write(f"{int(time.time())}\t{ip}\t{port}\t{'http' if http else 'tcp'}\t{len(data)}\t{line!r}\n")
            if http:
                w.write(RESP)
                await w.drain()
    except (asyncio.TimeoutError, OSError):
        pass
    finally:
        w.close()
async def main():
    host, port = sys.argv[1].rsplit(":", 1)
    srv = await asyncio.start_server(handle, host, int(port), backlog=4096)
    async with srv:
        await srv.serve_forever()
log = open(sys.argv[2], "a", buffering=1)
asyncio.run(main())
