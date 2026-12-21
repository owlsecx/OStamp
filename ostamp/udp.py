

from __future__ import annotations
from .deps import Optional, Tuple, asyncio, socket, time
from .constants import DEFAULT_UDP_RETRIES, DEFAULT_UDP_TIMEOUT

# ═══════════════════════════════════════════════════════════════
#   UDP HANDLER
# ═══════════════════════════════════════════════════════════════

class RealUDPHandler:
    def __init__(self, timeout: float = DEFAULT_UDP_TIMEOUT, retries: int = DEFAULT_UDP_RETRIES):
        self.timeout = timeout
        self.retries = retries

    async def probe(self, ip: str, port: int,
                    probe_data: Optional[bytes] = None) -> Tuple[Optional[bytes], float]:
        start = time.time()
        resp  = None
        sock  = None
        try:
            loop = asyncio.get_event_loop()
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setblocking(False)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", 0))
            if probe_data:
                sock.sendto(probe_data, (ip, port))
            for attempt in range(self.retries):
                try:
                    data = await asyncio.wait_for(
                        loop.sock_recv(sock, 4096), timeout=self.timeout)
                    resp = data
                    break
                except asyncio.TimeoutError:
                    if attempt < self.retries - 1:
                        await asyncio.sleep(0.1 * (attempt + 1))
                        if probe_data:
                            sock.sendto(probe_data, (ip, port))
        except Exception:
            pass
        finally:
            if sock:
                try: sock.close()
                except Exception: pass
        return resp, (time.time() - start) * 1000
