"""SOCKS5 ingress and randomly selected, single-use reverse resources."""

import asyncio
import errno
import functools
import itertools
import logging
import os
import random
import socket
from collections import OrderedDict
from dataclasses import dataclass
from typing import Self

from .._io import negotiate_server, read_exact, read_reply, read_request
from .._logging import failure_level, log_event
from .._relay import Relay, create_relay, ensure_supported
from ..errors import ProtocolError
from ..models import Target
from ..protocol import Command, ReplyCode, encode_connect, encode_reply
from ._common import (
    DEFAULT_REVERSE_DOMAIN,
    REGISTRATION_ACK,
    REGISTRATION_HELLO,
    canonical_domain,
    failure_reply,
    validate_grace_period,
)
from ._options import ReverseServerOptions

logger = logging.getLogger(__name__)
type User = bytes | None
_connection_ids = itertools.count(1)
_resource_ids = itertools.count(1)
_ACCEPT_RETRY_DELAY = 0.1
_ACCEPT_RESOURCE_ERRORS = {
    errno.EMFILE,
    errno.ENFILE,
    errno.ENOBUFS,
    errno.ENOMEM,
    getattr(errno, "WSAEMFILE", errno.EMFILE),
    getattr(errno, "WSAENOBUFS", errno.ENOBUFS),
}


@dataclass(eq=False, slots=True)
class _Resource:
    socket: socket.socket
    user: User
    done: asyncio.Future[None]
    resource_id: int = 0
    registration_task: asyncio.Task | None = None
    state: str = "registering"
    index: int | None = None
    watching: bool = False
    idle_task: asyncio.Task | None = None
    timer: asyncio.TimerHandle | None = None


@dataclass(eq=False, slots=True)
class _Pending:
    user: User
    ready: asyncio.Future[_Resource]
    resource: _Resource | None = None
    queued: bool = True


class ReverseServer:
    """Register reverse streams or dispatch business CONNECTs by raw username.

    Construct without I/O, then start on one asyncio loop. Resources are chosen
    uniformly at random within a username's idle pool and are never reused.
    The reserved registration domain matches all ports, case-insensitively.
    """

    def __init__(
        self,
        registration_domain: str = DEFAULT_REVERSE_DOMAIN,
        *,
        options: ReverseServerOptions | None = None,
    ) -> None:
        self._registration_domain = canonical_domain(registration_domain)
        if options is not None and not isinstance(options, ReverseServerOptions):
            raise TypeError("options must be ReverseServerOptions")
        self._options = options or ReverseServerOptions()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._listener: socket.socket | None = None
        self._accept_reserve_fd: int | None = None
        self._accept_task: asyncio.Task | None = None
        self._sessions: set[asyncio.Task] = set()
        self._idle_tasks: set[asyncio.Task] = set()
        self._resources: set[_Resource] = set()
        self._pools: dict[User, list[_Resource]] = {}
        self._resource_counts: dict[User, int] = {}
        self._business_counts: dict[User, int] = {}
        self._business_count = 0
        self._slots_in_use = 0
        self._pending: dict[User, OrderedDict[_Pending, None]] = {}
        self._pending_count = 0
        self._lock = asyncio.Lock()
        self._stopped = asyncio.Event()
        self._state = "new"
        self._accept_error: BaseException | None = None
        self._close_task: asyncio.Task | None = None

    @property
    def registration_domain(self) -> str:
        return self._registration_domain

    @property
    def address(self) -> tuple[str, int]:
        if self._listener is None:
            raise RuntimeError("server is not listening")
        address = self._listener.getsockname()
        return address[0], address[1]

    @property
    def active_connections(self) -> int:
        """Accepted sockets, including handshakes, idle resources and business."""
        return len(self._sessions)

    @property
    def resource_count(self) -> int:
        """Reserved, idle and claimed resources, including those in transfer."""
        return len(self._resources)

    @property
    def idle_connections(self) -> int:
        return sum(map(len, self._pools.values()))

    @property
    def pending_connections(self) -> int:
        """Business requests queued while their exact username has no resource."""
        return self._pending_count

    @property
    def business_connections(self) -> int:
        """Admitted business requests: queued, connecting their target or relaying."""
        return self._business_count

    @property
    def slots_in_use(self) -> int:
        """Global resource quota usage, summed over independently owned user slots."""
        return self._slots_in_use

    def slot_count(self, user: User = None) -> int:
        """Quota slots for this exact user: max(registrations, business requests)."""
        if user is not None and not isinstance(user, bytes):
            raise TypeError("user must be bytes or None")
        return max(
            self._resource_counts.get(user, 0), self._business_counts.get(user, 0)
        )

    def idle_count(self, user: User = None) -> int:
        """Count idle resources for this exact user; None selects the default."""
        if user is not None and not isinstance(user, bytes):
            raise TypeError("user must be bytes or None")
        return len(self._pools.get(user, ()))

    def _check_loop(self) -> asyncio.AbstractEventLoop:
        loop = asyncio.get_running_loop()
        if self._loop is not None and self._loop is not loop:
            raise RuntimeError("server must be used on its original event loop")
        return loop

    def _log_event(self, level: int, event: str, **fields: object) -> None:
        log_event(logger, level, event, server_id=id(self), **fields)

    async def start(self, host: str = "127.0.0.1", port: int = 1080) -> None:
        loop = self._check_loop()
        if (
            isinstance(port, bool)
            or not isinstance(port, int)
            or not 0 <= port <= 65535
        ):
            raise ValueError("listen port must be in 0..65535")
        async with self._lock:
            if self._state != "new":
                raise RuntimeError("server can only be started once")
            ensure_supported(loop, self._options.relay_backend)
            self._loop = loop
            addresses = await loop.getaddrinfo(
                host, port, type=socket.SOCK_STREAM, flags=socket.AI_PASSIVE
            )
            last_error: OSError | None = None
            for family, kind, proto, _name, endpoint in addresses:
                listener = None
                try:
                    listener = socket.socket(family, kind, proto)
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if family == socket.AF_INET6:
                        listener.setsockopt(
                            socket.IPPROTO_IPV6,
                            socket.IPV6_V6ONLY,
                            int(self._options.ipv6_only),
                        )
                    listener.setblocking(False)
                    listener.bind(endpoint)
                    listener.listen(self._options.backlog)
                except OSError as exc:
                    last_error = exc
                    if listener is not None:
                        listener.close()
                    continue
                self._listener = listener
                break
            if self._listener is None:
                raise last_error or OSError("no usable listener address")
            self._state = "running"
            self._accept_task = loop.create_task(self._accept_loop())
            self._accept_task.add_done_callback(self._accept_done)
            self._log_event(
                logging.INFO,
                "reverse_server_started",
                listen=self.address,
                registration_domain=self.registration_domain,
                queue_timeout=self._options.queue_timeout,
                max_pending_connections=self._options.max_pending_connections,
            )

    async def _accept_loop(self) -> None:
        assert self._loop is not None and self._listener is not None
        while True:
            connection = None
            peer = None
            stage = "accept_reserve"
            try:
                if os.name == "posix" and self._accept_reserve_fd is None:
                    self._accept_reserve_fd = os.open(
                        os.devnull, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                    )
                stage = "accept"
                connection, peer = await self._loop.sock_accept(self._listener)
                if len(self._sessions) >= self._options.max_connections:
                    self._log_event(
                        logging.WARNING,
                        "reverse_connection_rejected",
                        peer=peer,
                        reason="max_connections",
                        connections=self.active_connections,
                        max_connections=self._options.max_connections,
                    )
                    connection.close()
                    continue
                stage = "connection_setup"
                connection.setblocking(False)
                connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                task = self._loop.create_task(self._serve_connection(connection, peer))
            except OSError as exc:
                if connection is not None:
                    connection.close()
                if exc.errno not in _ACCEPT_RESOURCE_ERRORS:
                    raise
                rejected = connection is not None
                if stage == "accept":
                    rejected = self._reject_pending_connection()
                self._log_event(
                    logging.WARNING,
                    "reverse_accept_resource_exhausted",
                    stage=stage,
                    error_type=type(exc).__name__,
                    errno=exc.errno,
                    peer=peer,
                    rejected=rejected,
                    connections=self.active_connections,
                    retry_in_ms=_ACCEPT_RETRY_DELAY * 1000,
                )
                # Yield even if the listener stays readable while resources are
                # exhausted, leaving existing sessions free to make progress.
                await asyncio.sleep(_ACCEPT_RETRY_DELAY)
                continue
            except BaseException:
                if connection is not None:
                    connection.close()
                raise
            self._sessions.add(task)
            task.add_done_callback(functools.partial(self._session_done, connection))

    def _reject_pending_connection(self) -> bool:
        """Temporarily release one FD to accept and close one pending client."""
        if self._accept_reserve_fd is None:
            return False
        os.close(self._accept_reserve_fd)
        self._accept_reserve_fd = None
        assert self._listener is not None
        try:
            connection, _peer = self._listener.accept()
        except OSError as exc:
            # Another thread/process may take the freed capacity, or the client
            # may disappear. Restore the reserve after the retry delay instead.
            if exc.errno not in _ACCEPT_RESOURCE_ERRORS | {
                errno.EAGAIN,
                errno.EWOULDBLOCK,
                errno.ECONNABORTED,
                errno.EINTR,
            }:
                raise
            return False
        connection.close()
        return True

    def _accept_done(self, task: asyncio.Task) -> None:
        if not task.cancelled():
            self._accept_error = task.exception()
        if self._accept_error is not None:
            self._log_event(
                logging.ERROR,
                "reverse_accept_failed",
                error_type=type(self._accept_error).__name__,
            )
        self._stopped.set()
        if self._accept_error is not None and self._state == "running":
            self._state = "closing"
            self._close_task = self._check_loop().create_task(self._close(0.0, None))

    def _session_done(self, connection: socket.socket, task: asyncio.Task) -> None:
        # Also closes tasks cancelled before their coroutine first runs.
        connection.close()
        self._sessions.discard(task)
        if not task.cancelled() and (error := task.exception()) is not None:
            logger.error("unhandled reverse session error", exc_info=error)

    def _check_slot_limit(self, user: User, registrations: int, business: int) -> int:
        slots = max(registrations, business)
        added = slots - self.slot_count(user)
        limit = self._options.max_resources_per_user
        if (limit is not None and slots > limit) or (
            self._slots_in_use + added > self._options.max_resources
        ):
            if limit is not None and slots > limit:
                fields = {
                    "reason": "max_resources_per_user",
                    "user_slots": self.slot_count(user),
                    "max_resources_per_user": limit,
                }
            else:
                fields = {
                    "reason": "max_resources",
                    "slots": self.slots_in_use,
                    "max_resources": self._options.max_resources,
                }
            self._log_event(
                logging.WARNING,
                "reverse_slot_rejected",
                user=user,
                **fields,
            )
            raise ProtocolError("reverse resource slot limit reached")
        return added

    def _admit_business(self, user: User) -> None:
        count = self._business_counts.get(user, 0)
        added = self._check_slot_limit(
            user, self._resource_counts.get(user, 0), count + 1
        )
        self._business_counts[user] = count + 1
        self._business_count += 1
        self._slots_in_use += added

    def _release_business(self, user: User) -> None:
        before = self.slot_count(user)
        remaining = self._business_counts[user] - 1
        if remaining:
            self._business_counts[user] = remaining
        else:
            del self._business_counts[user]
        self._business_count -= 1
        self._slots_in_use += self.slot_count(user) - before

    def _reserve(self, connection: socket.socket, user: User) -> _Resource:
        count = self._resource_counts.get(user, 0)
        added = self._check_slot_limit(
            user, count + 1, self._business_counts.get(user, 0)
        )
        resource = _Resource(
            connection,
            user,
            self._check_loop().create_future(),
            resource_id=next(_resource_ids),
        )
        self._resources.add(resource)
        self._resource_counts[user] = count + 1
        self._slots_in_use += added
        self._log_event(
            logging.DEBUG,
            "reverse_resource_reserved",
            user=user,
            resource_id=resource.resource_id,
        )
        return resource

    def _publish(self, resource: _Resource) -> None:
        pool = self._pools.setdefault(resource.user, [])
        resource.index = len(pool)
        resource.state = "idle"
        pool.append(resource)
        loop = self._check_loop()
        resource.idle_task = loop.create_task(self._watch_idle(resource))
        self._idle_tasks.add(resource.idle_task)
        resource.idle_task.add_done_callback(self._idle_tasks.discard)
        resource.watching = True
        if self._options.idle_timeout is not None:
            resource.timer = loop.call_later(
                self._options.idle_timeout, self._retire, resource
            )
        self._log_event(
            logging.DEBUG,
            "reverse_resource_published",
            user=resource.user,
            resource_id=resource.resource_id,
        )
        self._dispatch_pending(resource.user)

    def _remove_pending(self, pending: _Pending) -> None:
        if not pending.queued:
            return
        queue = self._pending[pending.user]
        del queue[pending]
        if not queue:
            del self._pending[pending.user]
        pending.queued = False
        self._pending_count -= 1

    def _dispatch_pending(self, user: User) -> None:
        while queue := self._pending.get(user):
            pending = next(iter(queue))
            if pending.ready.done():
                self._remove_pending(pending)
                continue
            resource = self._take(user)
            if resource is None:
                return
            self._remove_pending(pending)
            # Reserve for the oldest request before waking it, so a newer
            # request cannot steal the resource. The pending object also owns
            # it until the awaiting coroutine actually resumes.
            pending.resource = resource
            pending.ready.set_result(resource)

    async def _wait_for_resource(
        self,
        user: User,
        *,
        connection_id: int | None = None,
        target: Target | None = None,
    ) -> _Resource:
        if resource := self._take(user):
            return resource
        # Waiting requests retain accepted sockets. Leave an admission slot
        # when only waiters remain so a new registration can replenish them.
        limit = min(
            self._options.max_pending_connections, self._options.max_connections - 1
        )
        if self._pending_count >= limit:
            self._log_event(
                logging.WARNING,
                "reverse_queue_rejected",
                user=user,
                connection_id=connection_id,
                target=target,
                reason="queue_full",
                pending=self.pending_connections,
                queue_limit=limit,
            )
            raise ProtocolError("reverse request queue is full")
        pending = _Pending(user, self._check_loop().create_future())
        self._pending.setdefault(user, OrderedDict())[pending] = None
        self._pending_count += 1
        self._log_event(
            logging.INFO,
            "reverse_business_queued",
            user=user,
            connection_id=connection_id,
            target=target,
            user_pending=len(self._pending[user]),
            queue_timeout=self._options.queue_timeout,
        )
        try:
            async with asyncio.timeout(self._options.queue_timeout):
                return await pending.ready
        except BaseException:
            # Cancellation/timeout can race with delivery after the resource
            # was removed from the idle pool but before this task resumed.
            if pending.resource is not None:
                self._retire(pending.resource)
            raise
        finally:
            self._remove_pending(pending)

    def _remove_idle(self, resource: _Resource) -> None:
        if resource.index is not None:
            pool = self._pools[resource.user]
            last = pool.pop()
            if last is not resource:
                pool[resource.index] = last
                last.index = resource.index
            resource.index = None
            if not pool:
                del self._pools[resource.user]
        if resource.watching:
            if resource.idle_task is not asyncio.current_task():
                resource.idle_task.cancel()
            resource.watching = False
        if resource.timer is not None:
            resource.timer.cancel()
            resource.timer = None

    async def _watch_idle(self, resource: _Resource) -> None:
        try:
            data = await self._check_loop().sock_recv(resource.socket, 1)
            reason = "unsolicited_data" if data else "idle_eof"
        except OSError:
            reason = "idle_socket_error"
        self._idle_readable(resource, reason)

    def _idle_readable(self, resource: _Resource, reason: str | None = None) -> None:
        if resource.state != "idle":
            return
        if reason is None:
            try:
                data = resource.socket.recv(1, socket.MSG_PEEK)
                reason = "unsolicited_data" if data else "idle_eof"
            except BlockingIOError:
                return
            except OSError:
                reason = "idle_socket_error"
        # EOF, reset or unsolicited bytes: no Agent data is valid before CONNECT.
        self._log_event(
            logging.INFO if reason == "idle_eof" else logging.WARNING,
            "reverse_idle_disconnected",
            user=resource.user,
            resource_id=resource.resource_id,
            reason=reason,
        )
        self._retire(resource)

    def _take(self, user: User) -> _Resource | None:
        while pool := self._pools.get(user):
            resource = pool[random.randrange(len(pool))]
            self._remove_idle(resource)
            # A ready EOF callback may not have run yet. No bytes are consumed.
            try:
                data = resource.socket.recv(1, socket.MSG_PEEK)
                reason = "unsolicited_data" if data else "idle_eof"
            except BlockingIOError:
                resource.state = "claimed"
                return resource
            except OSError:
                reason = "idle_socket_error"
            self._log_event(
                logging.INFO if reason == "idle_eof" else logging.WARNING,
                "reverse_idle_disconnected",
                user=resource.user,
                resource_id=resource.resource_id,
                reason=reason,
            )
            self._retire(resource)
        return None

    def _retire(self, resource: _Resource) -> None:
        if resource.state == "closed":
            return
        previous_state = resource.state
        self._remove_idle(resource)
        resource.state = "closed"
        resource.socket.close()
        self._resources.discard(resource)
        before = self.slot_count(resource.user)
        remaining = self._resource_counts[resource.user] - 1
        if remaining:
            self._resource_counts[resource.user] = remaining
        else:
            del self._resource_counts[resource.user]
        self._slots_in_use += self.slot_count(resource.user) - before
        if not resource.done.done():
            resource.done.set_result(None)
        self._log_event(
            logging.DEBUG,
            "reverse_resource_closed",
            user=resource.user,
            resource_id=resource.resource_id,
            reason=previous_state,
        )

    async def _serve_connection(
        self, connection: socket.socket, peer: tuple | None = None
    ) -> None:
        negotiated = reply_started = False
        business_admitted = False
        resource: _Resource | None = None
        relay: Relay | None = None
        loop = self._check_loop()
        connection_id = next(_connection_ids)
        started = loop.time()
        user = None
        target = None
        stage = "socks_handshake"
        outcome = "closed"
        try:
            self._log_event(
                logging.DEBUG,
                "reverse_socket_accepted",
                connection_id=connection_id,
                peer=peer,
            )
            async with asyncio.timeout(self._options.handshake_timeout):
                credentials = await negotiate_server(connection)
                if credentials is None:
                    return
                user, _password = credentials
                negotiated = True
                command, address = await read_request(connection)
                if command != Command.CONNECT:
                    raise ProtocolError(
                        "only TCP CONNECT is implemented",
                        ReplyCode.COMMAND_NOT_SUPPORTED,
                    )
                target = Target(address.host, address.port)
            if self._state != "running":
                return
            if (
                isinstance(target.host, str)
                and canonical_domain(target.host) == self.registration_domain
            ):
                stage = "registration_reserve"
                resource = self._reserve(connection, user)
                resource.registration_task = asyncio.current_task()
                reply_started = True
                async with asyncio.timeout(self._options.reply_timeout):
                    await loop.sock_sendall(connection, encode_reply(ReplyCode.SUCCESS))
                async with asyncio.timeout(self._options.registration_timeout):
                    stage = "registration_hello"
                    hello = await read_exact(connection, len(REGISTRATION_HELLO))
                    if hello != REGISTRATION_HELLO:
                        raise ProtocolError("invalid reverse registration hello")
                if self._state != "running":
                    return
                async with asyncio.timeout(self._options.reply_timeout):
                    stage = "registration_ack"
                    await loop.sock_sendall(connection, REGISTRATION_ACK)
                if self._state != "running":
                    return
                self._publish(resource)
                self._log_event(
                    logging.INFO,
                    "reverse_registered",
                    user=user,
                    connection_id=connection_id,
                    resource_id=resource.resource_id,
                    target=target,
                    elapsed_ms=round((loop.time() - started) * 1000, 3),
                )
                # The registration handler owns the socket until its one use ends.
                # Claiming removes its idle FD watcher before any business I/O.
                stage = "resource_lifetime"
                await resource.done
            else:
                self._log_event(
                    logging.INFO,
                    "reverse_business_requested",
                    user=user,
                    connection_id=connection_id,
                    target=target,
                )
                stage = "business_admission"
                self._admit_business(user)
                business_admitted = True
                stage = "resource_wait"
                waiting = loop.time()
                resource = await self._wait_for_resource(
                    user, connection_id=connection_id, target=target
                )
                # An idle reader must relinquish socket ownership before CONNECT
                # can provoke a reply, including cancelled Windows overlapped I/O.
                if resource.idle_task is not None:
                    await asyncio.gather(resource.idle_task, return_exceptions=True)
                self._log_event(
                    logging.INFO,
                    "reverse_resource_claimed",
                    user=user,
                    connection_id=connection_id,
                    resource_id=resource.resource_id,
                    target=target,
                    wait_ms=round((loop.time() - waiting) * 1000, 3),
                )
                stage = "pipe_setup"
                relay = create_relay(
                    connection,
                    resource.socket,
                    backend=self._options.relay_backend,
                    byte_budget=self._options.splice_byte_budget,
                    call_budget=self._options.splice_call_budget,
                )
                reply_started = True
                stage = "business_reply"
                async with asyncio.timeout(self._options.reply_timeout):
                    await loop.sock_sendall(connection, encode_reply(ReplyCode.SUCCESS))
                self._log_event(
                    logging.INFO,
                    "reverse_business_accepted",
                    user=user,
                    connection_id=connection_id,
                    resource_id=resource.resource_id,
                    target=target,
                    elapsed_ms=round((loop.time() - started) * 1000, 3),
                )
                connecting = loop.time()
                async with asyncio.timeout(self._options.request_timeout):
                    stage = "reverse_connect"
                    await loop.sock_sendall(resource.socket, encode_connect(target))
                    # The CONNECT frame owns the writer until completely sent.
                    # Uplink then runs immediately; the reply remains the sole
                    # reader of the reverse socket until its full BND is consumed.
                    relay.start(forward_only=True)
                    stage = "agent_reply"
                    await relay.read_handshake(read_reply(resource.socket))
                self._log_event(
                    logging.INFO,
                    "reverse_target_connected",
                    user=user,
                    connection_id=connection_id,
                    resource_id=resource.resource_id,
                    target=target,
                    elapsed_ms=round((loop.time() - connecting) * 1000, 3),
                )
                stage = "relay"
                relay.start_reverse()
                await relay.wait()
            outcome = "completed"
        except asyncio.CancelledError:
            outcome = "cancelled"
            raise
        except Exception as exc:
            outcome = "failed"
            level = failure_level(exc)
            if stage == "relay" and isinstance(exc, OSError):
                level = logging.INFO
            elif stage == "socks_handshake" and isinstance(exc, ValueError):
                level = logging.WARNING
            self._log_event(
                level,
                "reverse_session_failed",
                **({"user": user} if negotiated else {}),
                connection_id=connection_id,
                resource_id=resource.resource_id if resource is not None else None,
                target=target,
                stage=stage,
                error_type=type(exc).__name__,
                errno=exc.errno if isinstance(exc, OSError) else None,
                reply_code=failure_reply(exc)
                if negotiated and not reply_started
                else None,
                elapsed_ms=round((loop.time() - started) * 1000, 3),
                wait_ms=(
                    round((loop.time() - waiting) * 1000, 3)
                    if stage == "resource_wait"
                    else None
                ),
            )
            if negotiated and not reply_started:
                try:
                    async with asyncio.timeout(self._options.reply_timeout):
                        await self._check_loop().sock_sendall(
                            connection, encode_reply(failure_reply(exc))
                        )
                except OSError, TimeoutError:
                    pass
        finally:
            if relay is not None:
                await relay.aclose()
            if resource is not None:
                self._retire(resource)
            connection.close()
            if business_admitted:
                self._release_business(user)
            self._log_event(
                logging.DEBUG,
                "reverse_session_closed",
                **({"user": user} if negotiated else {}),
                connection_id=connection_id,
                resource_id=resource.resource_id if resource is not None else None,
                target=target,
                stage=stage,
                reason=outcome,
                elapsed_ms=round((loop.time() - started) * 1000, 3),
            )

    async def serve_forever(self) -> None:
        self._check_loop()
        if self._state != "running":
            raise RuntimeError("start the server before serve_forever")
        try:
            await self._stopped.wait()
            if self._accept_error is not None:
                raise self._accept_error
        finally:
            await self.aclose()

    async def aclose(self, grace_period: float = 0.0) -> None:
        loop = self._check_loop()
        validate_grace_period(grace_period)
        async with self._lock:
            if self._state == "closed":
                return
            if self._close_task is None:
                self._state = "closing"
                self._close_task = loop.create_task(
                    self._close(grace_period, asyncio.current_task())
                )
            closing = self._close_task
        try:
            await asyncio.shield(closing)
        except asyncio.CancelledError:
            await asyncio.shield(closing)
            raise

    async def _close(self, grace_period: float, initiator: asyncio.Task | None) -> None:
        try:
            if self._accept_task is not None:
                self._accept_task.cancel()
                await asyncio.gather(self._accept_task, return_exceptions=True)
            if self._listener is not None:
                self._listener.close()
                self._listener = None
            for queue in tuple(self._pending.values()):
                for pending in tuple(queue):
                    self._remove_pending(pending)
                    pending.ready.cancel()
            for resource in tuple(self._resources):
                if resource.state != "claimed":
                    if (
                        resource.registration_task is not None
                        and resource.registration_task is not initiator
                    ):
                        # Closing a raw socket alone does not wake a pending
                        # sock_recv waiting for HELLO. Registration and idle
                        # streams are closed immediately, outside relay grace.
                        resource.registration_task.cancel()
                    self._retire(resource)
            pending = set(self._sessions) - {initiator}
            if grace_period and pending:
                await asyncio.wait(pending, timeout=grace_period)
        finally:
            if self._accept_reserve_fd is not None:
                os.close(self._accept_reserve_fd)
                self._accept_reserve_fd = None
            pending = set(self._sessions) - {initiator}
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            if self._idle_tasks:
                await asyncio.gather(*tuple(self._idle_tasks), return_exceptions=True)
            for resource in tuple(self._resources):
                self._retire(resource)
            self._sessions.difference_update(pending)
            self._state = "closed"
            self._stopped.set()
            self._log_event(logging.INFO, "reverse_server_stopped")

    async def __aenter__(self) -> Self:
        self._check_loop()
        return self

    async def __aexit__(self, *_exc) -> None:
        await self.aclose()
