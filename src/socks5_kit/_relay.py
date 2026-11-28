"""Selectable TCP forwarding with the same staged handshake ownership."""

import asyncio
import socket
from collections.abc import Awaitable
from typing import Literal

from ._linux.splice import SpliceRelay
from ._linux.splice import ensure_supported as ensure_splice_supported

type RelayBackend = Literal["recv_send", "splice"]


def validate_backend(backend: RelayBackend) -> None:
    if not isinstance(backend, str):
        raise TypeError("relay_backend must be a string")
    if backend not in ("recv_send", "splice"):
        raise ValueError("relay_backend must be 'recv_send' or 'splice'")


def ensure_supported(loop: asyncio.AbstractEventLoop, backend: RelayBackend) -> None:
    validate_backend(backend)
    if backend == "splice":
        ensure_splice_supported(loop)


class RecvSendRelay:
    """Bounded, backpressured socket I/O; does not own either endpoint."""

    def __init__(self, left: socket.socket, right: socket.socket):
        self.loop = asyncio.get_running_loop()
        self._left, self._right = left, right
        self._finished = self.loop.create_future()
        self._tasks: list[asyncio.Task] = []
        self._closed = self._started = self._reverse_started = False
        self._completed = 0

    def start(self, *, forward_only: bool = False) -> None:
        if self._started or self._closed:
            raise RuntimeError("relay can only be run once")
        self._started = True
        self._tasks.append(self.loop.create_task(self._pump(self._left, self._right)))
        if not forward_only:
            self.start_reverse()

    def start_reverse(self) -> None:
        if self._closed and self._finished.done():
            self._finished.result()
        if not self._started or self._closed or self._reverse_started:
            raise RuntimeError("reverse relay can only be started once")
        self._reverse_started = True
        self._tasks.append(self.loop.create_task(self._pump(self._right, self._left)))

    async def _pump(self, source: socket.socket, sink: socket.socket) -> None:
        moved = 0
        try:
            while chunk := await self.loop.sock_recv(source, 64 * 1024):
                # Finish this chunk before reading more: bounded memory and
                # natural backpressure, including while a handshake is pending.
                await self.loop.sock_sendall(sink, chunk)
                moved += len(chunk)
                if moved >= 256 * 1024:
                    moved = 0
                    await asyncio.sleep(0)
            sink.shutdown(socket.SHUT_WR)
        except Exception as exc:
            if not self._finished.done():
                self._finished.set_exception(exc)
            self.close()
        else:
            self._completed += 1
            if self._completed == 2 and not self._finished.done():
                self._finished.set_result(None)

    async def read_handshake[T](self, reply: Awaitable[T]) -> T:
        reader = asyncio.ensure_future(reply)
        try:
            await asyncio.wait(
                (reader, self._finished), return_when=asyncio.FIRST_COMPLETED
            )
            if self._finished.done():
                self._finished.result()
            return reader.result()
        except BaseException:
            self.close()
            raise
        finally:
            if not reader.done():
                reader.cancel()
            await asyncio.gather(reader, return_exceptions=True)

    async def wait(self) -> None:
        try:
            await self._finished
        finally:
            await self.aclose()

    async def run(self) -> None:
        self.start()
        await self.wait()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        current = asyncio.current_task()
        for task in self._tasks:
            if task is not current and not task.done():
                task.cancel()
        if not self._finished.done():
            self._finished.cancel()
        elif not self._finished.cancelled():
            self._finished.exception()

    async def aclose(self) -> None:
        self.close()
        # Drain cancelled socket operations before the owner closes/reuses the
        # endpoints, including overlapped I/O on Windows's ProactorEventLoop.
        current = asyncio.current_task()
        await asyncio.gather(
            *(task for task in self._tasks if task is not current),
            return_exceptions=True,
        )


type Relay = RecvSendRelay | SpliceRelay


def create_relay(
    left: socket.socket,
    right: socket.socket,
    *,
    backend: RelayBackend = "recv_send",
    byte_budget: int = 256 * 1024,
    call_budget: int = 8,
) -> Relay:
    validate_backend(backend)
    if backend == "splice":
        return SpliceRelay(
            left, right, byte_budget=byte_budget, call_budget=call_budget
        )
    return RecvSendRelay(left, right)
