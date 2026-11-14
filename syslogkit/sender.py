"""senders for the three transports (RFC 5426, RFC 6587, RFC 5425)."""

from __future__ import annotations

import asyncio
import socket
import ssl
from collections.abc import Iterable

from .framing import frame_non_transparent, frame_octet_counted
from .message import SyslogMessage, format
from .tls import TlsPolicyError, pinned_client_context, verify_pinned
from .udp import max_message_size

__all__ = [
    "MessageTooLarge",
    "send_tcp",
    "send_tls",
    "send_udp",
]


class MessageTooLarge(ValueError):  # noqa: N818 - reads better as a noun
    """The datagram would exceed the limit; it is refused rather than truncated or fragmented."""


def _bytes(message: bytes | SyslogMessage) -> bytes:
    return message if isinstance(message, bytes) else format(message)


def send_udp(
    message: bytes | SyslogMessage,
    host: str,
    port: int = 514,
    *,
    limit: int | None = None,
) -> int:
    """Send one message in one datagram (RFC 5426 sec. 3.1, sec. 3.2, sec. 3.3).

    Refuses (``MessageTooLarge``) a message over ``limit`` or over what one datagram can
    hold. RFC 5426 recommends 480 octets (IPv4) or 1180 (IPv6) when the path MTU is unknown;
    pass ``limit`` to enforce that. Returns the octets sent.
    """
    data = _bytes(message)
    family, _, _, _, address = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
    ceiling = max_message_size(family)
    if limit is not None:
        ceiling = min(ceiling, limit)
    if len(data) > ceiling:
        raise MessageTooLarge(f"{len(data)} octets exceeds the {ceiling}-octet limit")
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        return sock.sendto(data, address)


async def _send_stream(
    host: str,
    port: int,
    messages: Iterable[bytes | SyslogMessage],
    framing: str,
    context: ssl.SSLContext | None,
    server_hostname: str | None,
    pinned: Iterable[str] | None = None,
) -> int:
    reader, writer = await asyncio.open_connection(
        host, port, ssl=context, server_hostname=server_hostname if context else None
    )
    del reader
    if pinned is not None:
        try:
            verify_pinned(writer.get_extra_info("ssl_object"), pinned)
        except TlsPolicyError:
            writer.close()
            raise
    count = 0
    try:
        for message in messages:
            data = _bytes(message)
            writer.write(
                frame_octet_counted(data) if framing == "octet" else frame_non_transparent(data)
            )
            count += 1
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()
    return count


async def send_tcp(
    host: str,
    port: int,
    messages: Iterable[bytes | SyslogMessage],
    *,
    framing: str = "octet",
) -> int:
    """Send messages over plaintext TCP (RFC 6587 sec. 3.4); insecure by design.

    ``framing`` is ``"octet"`` (sec. 3.4.1) or ``"nontransparent"`` (sec. 3.4.2). Returns
    the number of messages written.
    """
    if framing not in ("octet", "nontransparent"):
        raise ValueError("framing is 'octet' or 'nontransparent'")
    return await _send_stream(host, port, messages, framing, None, None)


async def send_tls(
    host: str,
    port: int,
    messages: Iterable[bytes | SyslogMessage],
    context: ssl.SSLContext | None = None,
    *,
    server_hostname: str | None = None,
    pinned: Iterable[str] | None = None,
    unauthenticated_receiver: bool = False,
) -> int:
    """Send octet-counted messages over TLS (RFC 5425 sec. 4.3). Returns the count written.

    ``server_hostname`` defaults to ``host`` and is checked against the certificate by a
    context from :func:`syslogkit.tls.client_context`.

    ``pinned`` is a list of ``label:HH:...`` certificate fingerprints (RFC 5425 sec. 4.2.2) the
    peer must match, checked right after the handshake and before any message is written; a
    mismatch closes the connection and raises :class:`syslogkit.tls.TlsPolicyError`. With
    ``pinned`` and no ``context``, :func:`syslogkit.tls.pinned_client_context` is used, which
    skips chain and name validation: the pin is then the only authentication (sec. 5.1).

    A context that verifies nothing (``verify_mode`` of ``CERT_NONE``, as
    :func:`syslogkit.tls.pinned_client_context` returns) with no fingerprints would send to
    whoever answers, with nothing checked, so it raises :class:`syslogkit.tls.TlsPolicyError`
    before connecting. RFC 5425 sec. 5.4 does describe that policy for environments where
    confidentiality does not matter; ``unauthenticated_receiver=True`` says that is what is
    wanted.
    """
    pins = None if pinned is None else list(pinned)
    if context is None:
        if pins is None:
            raise TlsPolicyError("give a verifying context, or fingerprints to pin")
        context = pinned_client_context()
    if context.verify_mode == ssl.CERT_NONE and not pins and not unauthenticated_receiver:
        raise TlsPolicyError(
            "this context verifies nothing and no fingerprints were given to pin, so the "
            "receiver would be unauthenticated; pass pinned=[...], a verifying context, or "
            "unauthenticated_receiver=True (RFC 5425 sec. 5.4)"
        )
    if unauthenticated_receiver and not pins:
        pins = None  # the caller chose no check; an empty pin list must not turn into one that never matches
    return await _send_stream(host, port, messages, "octet", context, server_hostname or host, pins)
