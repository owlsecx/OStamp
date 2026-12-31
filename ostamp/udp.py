from __future__ import annotations

from .deps import Optional, Tuple, asyncio, socket, time
from .waiting import within
from .constants import DEFAULT_UDP_RETRIES, DEFAULT_UDP_TIMEOUT

# ═══════════════════════════════════════════════════════════════
#   UDP HANDLER
# ═══════════════════════════════════════════════════════════════

class RealUDPHandler:
    def __init__(self, timeout: float = DEFAULT_UDP_TIMEOUT, retries: int = DEFAULT_UDP_RETRIES):
        self.timeout = timeout
        self.retries = retries

    async def probe(self, ip: str, port: int, probe_data: bytes) -> Tuple[Optional[bytes], str, float]:
        """(answer, state, milliseconds). A connected socket learns from the
        kernel when the host says that the port is closed."""
        start = time.time()
        loop  = asyncio.get_running_loop()
        state = "filtered"
        resp  = None
        with socket.socket(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            try:
                sock.connect((ip, port))
                for _ in range(self.retries):
                    sock.send(probe_data)
                    try:
                        resp  = await within(self.timeout, loop.sock_recv(sock, 4096))
                        state = "open"
                        break
                    except asyncio.TimeoutError:
                        continue
            except ConnectionRefusedError:
                state = "closed"
            except OSError:
                pass
        return resp, state, (time.time() - start) * 1000
