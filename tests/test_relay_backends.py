"""TCP forwarding checks runnable on Linux, macOS and Windows's default loop."""

import asyncio
import hashlib
import os
import socket
import sys
from contextlib import asynccontextmanager
from types import SimpleNamespace

import pytest

from socks5_kit import ServerOptions, Socks5Client, Socks5RewriteServer, Target
from socks5_kit._io import read_exact
from socks5_kit._relay import RecvSendRelay, create_relay, ensure_supported
from socks5_kit.errors import PlatformError
from socks5_kit.reverse import (
    ReverseAgent,
    ReverseAgentOptions,
    ReverseServer,
    ReverseServerOptions,
)
from tests.test_reverse_tcp import (
    REGISTRATION,
    LocalProxy,
    close_writer,
    connect_request,
    eventually,
    resource,
)
from tests.test_tcp import Service, request, run

pytestmark = pytest.mark.tcp_loopback
BACKENDS = [
    "recv_send",
    pytest.param(
        "splice",
        marks=pytest.mark.skipif(sys.platform != "linux", reason="Linux splice"),
    ),
]


@asynccontextmanager
async def tcp_pair():
    listener = socket.socket()
    client = socket.socket()
    accepted = None
    connecting = None
    try:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.setblocking(False)
        client.setblocking(False)
        loop = asyncio.get_running_loop()
        connecting = asyncio.create_task(
            loop.sock_connect(client, listener.getsockname())
        )
        accepted, _peer = await loop.sock_accept(listener)
        accepted.setblocking(False)
        await connecting
        for sock in (accepted, client):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        listener.close()
        yield accepted, client
    finally:
        if connecting is not None:
            connecting.cancel()
            await asyncio.gather(connecting, return_exceptions=True)
        if accepted is not None:
            accepted.close()
        client.close()
        listener.close()


async def receive_all(sock):
    chunks = []
    while chunk := await asyncio.get_running_loop().sock_recv(sock, 65536):
        chunks.append(chunk)
    return b"".join(chunks)


@pytest.mark.parametrize(
    "options", [ServerOptions, ReverseServerOptions, ReverseAgentOptions]
)
def test_default_backend_is_recv_send(options):
    assert options().relay_backend == "recv_send"
    assert options(relay_backend="splice").relay_backend == "splice"


@pytest.mark.parametrize(
    "options", [ServerOptions, ReverseServerOptions, ReverseAgentOptions]
)
@pytest.mark.parametrize("backend", [None, True, 1, "", "auto", "sendfile"])
def test_backend_options_reject_invalid_values(options, backend):
    with pytest.raises((TypeError, ValueError), match="relay_backend"):
        options(relay_backend=backend)


@pytest.mark.parametrize("backend", BACKENDS)
def test_multimegabyte_transfer_backpressure_and_half_close(backend):
    async def scenario():
        loop = asyncio.get_running_loop()
        payload = bytes(range(256)) * 8192
        response = b"response after upload EOF" * 16384
        async with tcp_pair() as (left, sender), tcp_pair() as (right, receiver):
            for sock in (left, right, sender, receiver):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8192)
            relay = create_relay(left, right, backend=backend)

            async def upload():
                await loop.sock_sendall(sender, payload)
                sender.shutdown(socket.SHUT_WR)
                assert await receive_all(sender) == response

            async def download():
                assert await receive_all(receiver) == payload
                await loop.sock_sendall(receiver, response)
                receiver.shutdown(socket.SHUT_WR)

            try:
                await asyncio.gather(relay.run(), upload(), download())
            finally:
                await relay.aclose()
            assert left.fileno() >= 0 and right.fileno() >= 0

    run(scenario)


@pytest.mark.parametrize("backend", BACKENDS)
def test_staged_uplink_precedes_reply_and_downlink_keeps_payload_boundary(backend):
    async def scenario():
        loop = asyncio.get_running_loop()
        payload = b"upload before control reply" * 65536
        response = b"application immediately follows ACK"
        async with tcp_pair() as (left, sender), tcp_pair() as (right, receiver):
            relay = create_relay(left, right, backend=backend)
            relay.start(forward_only=True)

            async def client():
                await loop.sock_sendall(sender, payload)
                sender.shutdown(socket.SHUT_WR)
                assert await receive_all(sender) == response

            async def remote():
                assert await receive_all(receiver) == payload
                await loop.sock_sendall(receiver, b"ACK" + response)
                receiver.shutdown(socket.SHUT_WR)

            async def control():
                assert await relay.read_handshake(read_exact(right, 3)) == b"ACK"
                relay.start_reverse()
                await relay.wait()

            try:
                await asyncio.gather(client(), remote(), control())
            finally:
                await relay.aclose()

    run(scenario)


@pytest.mark.parametrize("backend", BACKENDS)
def test_cancelled_relay_drains_socket_readers_before_return(backend):
    async def scenario():
        before = asyncio.all_tasks()
        async with tcp_pair() as (left, _sender), tcp_pair() as (right, _receiver):
            relay = create_relay(left, right, backend=backend)
            task = asyncio.create_task(relay.run())
            await asyncio.sleep(0)
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await relay.aclose()
            assert asyncio.all_tasks() == before
            assert left.fileno() >= 0 and right.fileno() >= 0

    run(scenario)


def test_default_relay_needs_no_splice_pipe_or_public_fd_watchers(monkeypatch):
    async def scenario():
        loop = asyncio.get_running_loop()

        def unavailable(*_args, **_kwargs):
            raise AssertionError("default backend touched a platform-specific API")

        async with tcp_pair() as (left, sender), tcp_pair() as (right, receiver):
            monkeypatch.setattr(loop, "add_reader", unavailable)
            monkeypatch.setattr(loop, "add_writer", unavailable)
            monkeypatch.setattr(os, "pipe2", unavailable, raising=False)
            monkeypatch.setattr(os, "splice", unavailable, raising=False)
            relay = create_relay(left, right)
            assert isinstance(relay, RecvSendRelay)
            relay.start()
            await loop.sock_sendall(sender, b"portable")
            assert await read_exact(receiver, 8) == b"portable"
            await relay.aclose()

    run(scenario)


def test_only_explicit_splice_requires_linux(monkeypatch):
    monkeypatch.setattr(
        "socks5_kit._linux.splice.sys", SimpleNamespace(platform="win32")
    )

    async def scenario():
        loop = asyncio.get_running_loop()
        ensure_supported(loop, "recv_send")
        with pytest.raises(PlatformError, match="Linux"):
            ensure_supported(loop, "splice")

    run(scenario)


@pytest.mark.parametrize("backend", BACKENDS)
def test_rewrite_roundtrip_uses_selected_backend(backend):
    async def scenario():
        payload = b"portable rewrite payload" * 65536

        async def upstream(reader, writer):
            from tests.test_tcp import upstream_request

            assert (await upstream_request(reader, writer)).host == "mapped.example"
            from socks5_kit.protocol import encode_reply

            writer.write(encode_reply(0) + b"banner")
            await writer.drain()
            assert await reader.read() == payload
            writer.write(hashlib.sha256(payload).digest())
            await writer.drain()

        async with Service(upstream) as proxy:
            async with Socks5RewriteServer(
                lambda _target, _context: Target("mapped.example", 443),
                "127.0.0.1",
                proxy.port,
                options=ServerOptions(relay_backend=backend),
            ) as server:
                await server.start(port=0)
                reader, writer, reply, _bound = await request(
                    server, Target("original", 80)
                )
                try:
                    assert reply == 0
                    assert await reader.readexactly(6) == b"banner"
                    writer.write(payload)
                    await writer.drain()
                    writer.write_eof()
                    assert await reader.read() == hashlib.sha256(payload).digest()
                finally:
                    await close_writer(writer)

    run(scenario)


@pytest.mark.parametrize("server_backend", BACKENDS)
@pytest.mark.parametrize("agent_backend", BACKENDS)
def test_reverse_roundtrip_mixed_backends_and_idle_reader_handoff(
    server_backend, agent_backend, monkeypatch
):
    async def scenario():
        loop = asyncio.get_running_loop()
        payload = bytes(range(256)) * 8192

        def no_fd_watcher(*_args, **_kwargs):
            raise AssertionError("recv/send reverse needs no public FD watcher")

        if server_backend == agent_backend == "recv_send":
            monkeypatch.setattr(loop, "add_reader", no_fd_watcher)
            monkeypatch.setattr(loop, "add_writer", no_fd_watcher)

        async def destination(reader, writer):
            writer.write(b"target banner")
            await writer.drain()
            assert await reader.read() == payload
            writer.write(hashlib.sha256(payload).digest())
            await writer.drain()

        async with (
            Service(destination) as target,
            ReverseServer(
                options=ReverseServerOptions(relay_backend=server_backend)
            ) as server,
        ):
            await server.start(port=0)
            routing = LocalProxy(server, target.port)
            async with (
                Service(routing) as proxy,
                ReverseAgent(
                    REGISTRATION,
                    Socks5Client("127.0.0.1", proxy.port),
                    options=ReverseAgentOptions(
                        idle_connections=1,
                        max_connections=2,
                        relay_backend=agent_backend,
                    ),
                ) as agent,
            ):
                await agent.start()
                await eventually(lambda: server.idle_count() == 1)
                for _ in range(3):
                    reader, writer, reply, _bound = await connect_request(
                        server, Target("inside.example", 443)
                    )
                    try:
                        assert reply == 0
                        assert await reader.readexactly(13) == b"target banner"
                        writer.write(payload)
                        await writer.drain()
                        writer.write_eof()
                        assert await reader.read() == hashlib.sha256(payload).digest()
                    finally:
                        await close_writer(writer)
                    await eventually(lambda: server.idle_count() == 1)

    run(scenario)


def test_idle_eof_and_unsolicited_data_retire_only_affected_resource():
    async def scenario():
        async with ReverseServer() as server:
            await server.start(port=0)
            async with resource(server) as (_reader, writer):
                writer.write(b"invalid before CONNECT")
                await writer.drain()
                await eventually(lambda: server.resource_count == 0)
            async with resource(server) as (_reader, writer):
                await close_writer(writer)
                await eventually(lambda: server.resource_count == 0)
            async with resource(server):
                assert server.idle_count() == 1

    run(scenario)


def test_non_posix_reverse_needs_no_emergency_file_descriptor(monkeypatch):
    monkeypatch.setattr("socks5_kit.reverse._server.os", SimpleNamespace(name="nt"))

    async def scenario():
        async with ReverseServer() as server:
            await server.start(port=0)
            async with resource(server):
                assert server.idle_count() == 1
                assert server._accept_reserve_fd is None

    run(scenario)
