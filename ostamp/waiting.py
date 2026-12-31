from __future__ import annotations

from .deps import asyncio


async def within(seconds: float, work):
    """Result of a coroutine, or asyncio.TimeoutError.

    asyncio.wait_for can lose a cancellation that arrives while the work
    ends, and a scan of many ports would then go on after Ctrl+C."""
    task = asyncio.ensure_future(work)
    task.add_done_callback(lambda t: t.cancelled() or t.exception())
    try:
        done, _ = await asyncio.wait({task}, timeout=seconds)
    except asyncio.CancelledError:
        task.cancel()
        raise
    if not done:
        task.cancel()
        raise asyncio.TimeoutError
    return task.result()
