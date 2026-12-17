# vscbox ingress: forwards published ports to the editor. Part of vscbox; see
# LICENSE.
#
# Docker does not publish ports for a container that is attached only to an
# internal network, and the editor has to be only on one, or it would have a
# route out around the egress proxy. So this container, which is on both the
# box network and a routed one, holds the published ports (VSCBOX_PORT and
# VSCBOX_EXTRA_PORTS, on 127.0.0.1) and relays each connection, byte for
# byte, to the same port on the editor. It opens no other connection.
#
#   INGRESS_TARGET  the host to forward to (the editor's service name)
#   INGRESS_PORTS   the container ports to listen on, space-separated
#
# Standard library only.

import asyncio
import os


# One direction. On EOF, half-close the other side rather than closing it, so a
# reply still on its way back is not cut off.
async def _pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
    except (ConnectionError, OSError):
        pass


def _handler(target, port):
    async def handle(creader, cwriter):
        try:
            sreader, swriter = await asyncio.open_connection(target, port)
        except OSError:
            cwriter.close()
            return
        await asyncio.gather(_pipe(creader, swriter), _pipe(sreader, cwriter))
        for w in (swriter, cwriter):
            try:
                w.close()
            except (ConnectionError, OSError):
                pass

    return handle


async def main():
    target = os.environ["INGRESS_TARGET"]
    ports = [int(p) for p in os.environ["INGRESS_PORTS"].split()]
    servers = [
        await asyncio.start_server(_handler(target, p), "0.0.0.0", p) for p in ports
    ]
    print("ingress: forwarding %s to %s" % (" ".join(map(str, ports)), target), flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
