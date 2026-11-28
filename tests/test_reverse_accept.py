"""Admission resource exhaustion must preserve established reverse streams."""

import asyncio
import errno
import logging
import os
import resource as limits
import select
import socket
import subprocess
import sys
from contextlib import asynccontextmanager
from pathlib import Path

import pytest

from socks5_kit.protocol import encode_reply
from socks5_kit.reverse import ReverseServer
from tests.test_reverse_logging import (
    SERVER_LOGGER,
    assert_event_fields,
    events,
)
from tests.test_reverse_tcp import (
    DESTINATION,
    close_writer,
    closed,
    connect_request,
    eventually,
    resource,
    reverse_request,
)
from tests.test_tcp import run

pytestmark = pytest.mark.tcp_loopback


@asynccontextmanager
async def live_relay(server):
    async with resource(server) as (agent_reader, agent_writer):
        reader, writer, reply, _bound = await connect_request(server, DESTINATION)
        try:
            assert reply == 0
            await reverse_request(agent_reader)
            agent_writer.write(encode_reply(0) + b"ready")
            await agent_writer.drain()
            assert await reader.readexactly(5) == b"ready"
            yield agent_reader, agent_writer, reader, writer
        finally:
            await close_writer(writer)


def fail_pending_accept(monkeypatch, server, errors):
    original = socket.socket.accept

    def accept(listener):
        # Fail only when a real client is queued, as the kernel does on EMFILE.
        if (
            listener is server._listener
            and errors
            and select.select([listener], [], [], 0)[0]
        ):
            raise OSError(errors.pop(0), "injected accept resource failure")
        return original(listener)

    monkeypatch.setattr(socket.socket, "accept", accept)


@pytest.mark.parametrize(
    "error", [errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM]
)
def test_accept_exhaustion_rejects_new_client_and_preserves_live_relay(
    monkeypatch, caplog, error
):
    caplog.set_level(logging.DEBUG, logger=SERVER_LOGGER)

    async def scenario():
        baseline = len(os.listdir("/proc/self/fd"))
        async with ReverseServer() as server:
            await server.start(port=0)
            async with live_relay(server) as (
                agent_reader,
                agent_writer,
                reader,
                writer,
            ):
                errors = [error]
                fail_pending_accept(monkeypatch, server, errors)
                rejected_reader, rejected_writer = await asyncio.open_connection(
                    *server.address
                )
                try:
                    await closed(rejected_reader)
                finally:
                    await close_writer(rejected_writer)
                assert not errors
                record = events(caplog, "reverse_accept_resource_exhausted")[0]
                assert record.levelno == logging.WARNING
                assert record.errno == error
                assert record.stage == "accept"
                assert record.rejected is True
                assert record.connections == 2
                assert record.retry_in_ms == 100
                assert_event_fields(
                    record,
                    "server_id",
                    "stage",
                    "error_type",
                    "errno",
                    "rejected",
                    "connections",
                    "retry_in_ms",
                )
                assert server._accept_error is None
                assert not server._accept_task.done()
                assert server.resource_count == server.business_connections == 1
                writer.write(b"still up")
                await writer.drain()
                assert await agent_reader.readexactly(8) == b"still up"
                agent_writer.write(b"still down")
                await agent_writer.drain()
                assert await reader.readexactly(10) == b"still down"
                async with resource(server):
                    assert server.resource_count == 2
        assert len(os.listdir("/proc/self/fd")) == baseline

    run(scenario)


@pytest.mark.parametrize("race", [errno.EAGAIN, errno.EMFILE])
def test_emergency_accept_race_does_not_stop_listener(monkeypatch, caplog, race):
    caplog.set_level(logging.DEBUG, logger=SERVER_LOGGER)

    async def scenario():
        baseline = len(os.listdir("/proc/self/fd"))
        async with ReverseServer() as server:
            await server.start(port=0)
            errors = [errno.EMFILE, race]
            fail_pending_accept(monkeypatch, server, errors)
            async with resource(server):
                assert not errors
                record = events(caplog, "reverse_accept_resource_exhausted")[0]
                assert record.rejected is False
                assert server._accept_reserve_fd is not None
                assert server._accept_error is None
        assert len(os.listdir("/proc/self/fd")) == baseline

    run(scenario)


def test_connection_setup_exhaustion_closes_only_accepted_socket(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG, logger=SERVER_LOGGER)

    async def scenario():
        baseline = len(os.listdir("/proc/self/fd"))
        async with ReverseServer() as server:
            await server.start(port=0)
            async with resource(server):
                original = socket.socket.setsockopt
                fail = True

                def setsockopt(sock, level, option, value):
                    nonlocal fail
                    if (
                        fail
                        and level == socket.IPPROTO_TCP
                        and option == socket.TCP_NODELAY
                        and sock.getsockname() == server.address
                    ):
                        fail = False
                        raise OSError(errno.ENOBUFS, "injected socket setup failure")
                    return original(sock, level, option, value)

                monkeypatch.setattr(socket.socket, "setsockopt", setsockopt)
                reader, writer = await asyncio.open_connection(*server.address)
                try:
                    await closed(reader)
                finally:
                    await close_writer(writer)
                record = events(caplog, "reverse_accept_resource_exhausted")[0]
                assert record.stage == "connection_setup"
                assert record.errno == errno.ENOBUFS
                assert record.rejected is True
                assert record.peer
                assert server.resource_count == server.idle_connections == 1
                async with resource(server):
                    assert server.resource_count == 2
        assert len(os.listdir("/proc/self/fd")) == baseline

    run(scenario)


@pytest.mark.parametrize("shutdown", [False, True])
def test_reserve_fd_shortage_is_throttled_recoverable_and_cancellable(
    monkeypatch, caplog, shutdown
):
    caplog.set_level(logging.DEBUG, logger=SERVER_LOGGER)

    async def scenario():
        baseline = len(os.listdir("/proc/self/fd"))
        original = os.open
        attempts = []

        def open_file(path, flags, *args, **kwargs):
            if path == os.devnull and (shutdown or len(attempts) < 2):
                attempts.append(asyncio.get_running_loop().time())
                raise OSError(errno.EMFILE, "injected reserve descriptor failure")
            return original(path, flags, *args, **kwargs)

        monkeypatch.setattr(os, "open", open_file)
        async with ReverseServer() as server:
            await server.start(port=0)
            if shutdown:
                await eventually(lambda: bool(attempts))
                async with asyncio.timeout(0.05):
                    await server.aclose(grace_period=5)
            else:
                async with resource(server):
                    assert len(attempts) == 2
                    assert attempts[1] - attempts[0] >= 0.09
            records = events(caplog, "reverse_accept_resource_exhausted")
            assert len(records) == len(attempts)
            assert all(record.stage == "accept_reserve" for record in records)
            assert all(record.rejected is False for record in records)
            assert server._accept_error is None
        assert server._accept_reserve_fd is None
        assert len(os.listdir("/proc/self/fd")) == baseline

    run(scenario)


def test_fatal_listener_error_is_still_reported(monkeypatch, caplog):
    caplog.set_level(logging.DEBUG, logger=SERVER_LOGGER)

    async def scenario():
        baseline = len(os.listdir("/proc/self/fd"))
        loop = asyncio.get_running_loop()

        async def bad_listener(_listener):
            raise OSError(errno.EBADF, "injected invalid listener")

        monkeypatch.setattr(loop, "sock_accept", bad_listener)
        async with ReverseServer() as server:
            await server.start(port=0)
            with pytest.raises(OSError) as caught:
                await server.serve_forever()
            assert caught.value.errno == errno.EBADF
            assert events(caplog, "reverse_accept_failed")[0].levelno == logging.ERROR
            assert not events(caplog, "reverse_accept_resource_exhausted")
        assert len(os.listdir("/proc/self/fd")) == baseline

    run(scenario)


def _real_fd_exhaustion():
    """Lower only this subprocess's limit and actually fill its descriptor table."""

    async def scenario():
        baseline = len(os.listdir("/proc/self/fd"))
        async with ReverseServer() as server:
            await server.start(port=0)
            async with live_relay(server) as (
                agent_reader,
                agent_writer,
                reader,
                writer,
            ):
                incoming = socket.socket()
                incoming.setblocking(False)
                fillers = []
                _soft, hard = limits.getrlimit(limits.RLIMIT_NOFILE)
                limits.setrlimit(limits.RLIMIT_NOFILE, (64, hard))
                try:
                    while True:
                        try:
                            fillers.append(os.open(os.devnull, os.O_RDONLY))
                        except OSError as exc:
                            assert exc.errno == errno.EMFILE
                            break
                    assert incoming.connect_ex(server.address) in (0, errno.EINPROGRESS)
                    async with asyncio.timeout(2):
                        assert (
                            await asyncio.get_running_loop().sock_recv(incoming, 1)
                            == b""
                        )
                        writer.write(b"up under EMFILE")
                        await writer.drain()
                        assert await agent_reader.readexactly(15) == b"up under EMFILE"
                        agent_writer.write(b"down under EMFILE")
                        await agent_writer.drain()
                        assert await reader.readexactly(17) == b"down under EMFILE"
                    assert server._accept_error is None
                    assert server.active_connections == 2
                    assert server.resource_count == server.business_connections == 1
                finally:
                    for fd in fillers:
                        os.close(fd)
                    incoming.close()
                async with resource(server):
                    assert server.resource_count == 2
        assert len(os.listdir("/proc/self/fd")) == baseline

    run(scenario)


def test_real_emfile_rejects_new_client_preserves_relay_and_recovers():
    result = subprocess.run(
        [
            sys.executable,
            "-X",
            "dev",
            "-W",
            "error",
            "-c",
            "from tests.test_reverse_accept import _real_fd_exhaustion; "
            "_real_fd_exhaustion()",
        ],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stdout + result.stderr
