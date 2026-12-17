"""Lumitek/Ankuoo UDP protocol.

Home Assistant's built-in "recswitch" integration always sends device type 0xD1.
The switch silently drops packets whose type is not its own, and the outdoor REC
switch is type 0xDF, so the type is a parameter here.

Packet:  01 | flags | MAC (6) | payload length | AES-128-CBC payload
Payload: 00 | index (2) | device type | factory | license (2) | command | body
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import random
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

PORT = 18530
KEY = b"1234567890abcdef"  # fixed by the manufacturer, the same on every switch
FACTORY = 0xF1
LICENSE = 0x21B4

FLAG_REPLY = 0x02
FLAG_ENCRYPTED = 0x40

CMD_SET = 0x01
CMD_GET = 0x02
CMD_REPORT = 0x06

TRIES = 3
TIMEOUT = 1.5


def _cipher() -> Cipher:
    return Cipher(algorithms.AES(KEY), modes.CBC(KEY))


def build(mac: bytes, device_type: int, index: int, command: int, on: bool) -> bytes:
    """Build an encrypted request."""
    payload = struct.pack(
        "!BHBBHBBBBB",
        0, index, device_type, FACTORY, LICENSE,
        command, 0, 0, 0xFF if on else 0, 0xFF,
    ).ljust(16, b"\x04")
    enc = _cipher().encryptor()
    body = enc.update(payload) + enc.finalize()
    return struct.pack("!BB6sB", 1, FLAG_ENCRYPTED, mac, len(body)) + body


def parse(data: bytes) -> tuple[bytes, bool, int, int, bool] | None:
    """Return (mac, is_reply, index, command, is_on), or None if not a state packet."""
    if len(data) < 9:
        return None
    version, flags, mac, length = struct.unpack_from("!BB6sB", data)
    body = data[9:]
    if version != 1 or length != len(body):
        return None
    if flags & FLAG_ENCRYPTED:
        if not body or len(body) % 16:
            return None
        dec = _cipher().decryptor()
        body = dec.update(body) + dec.finalize()
    if len(body) < 12:
        return None
    _, index, _, _, _, command = struct.unpack_from("!BHBBHB", body)
    if command not in (CMD_SET, CMD_GET, CMD_REPORT):
        return None
    return mac, bool(flags & FLAG_REPLY), index, command, body[10] == 0xFF


class RecClient(asyncio.DatagramProtocol):
    """Talks to one switch."""

    def __init__(self, host: str, mac: bytes, device_type: int) -> None:
        self.host = host
        self.mac = mac
        self.device_type = device_type
        self.on_report: Callable[[bool], None] | None = None
        self._transport: asyncio.DatagramTransport | None = None
        self._pending: dict[tuple[int, int], asyncio.Future[bool]] = {}
        self._lock = asyncio.Lock()

    async def open(self, port: int = PORT) -> None:
        """Open the socket; state broadcasts arrive on PORT."""
        loop = asyncio.get_running_loop()
        await loop.create_datagram_endpoint(lambda: self, local_addr=("0.0.0.0", port))

    def close(self) -> None:
        if self._transport:
            self._transport.close()
            self._transport = None

    def connection_made(self, transport) -> None:
        self._transport = transport

    def error_received(self, exc: Exception) -> None:
        """Ignore ICMP errors; the request times out instead."""

    def datagram_received(self, data: bytes, addr) -> None:
        if addr[0] != self.host or (msg := parse(data)) is None or msg[0] != self.mac:
            return
        _, is_reply, index, command, is_on = msg
        if command == CMD_REPORT:
            if self.on_report:
                self.on_report(is_on)
        elif is_reply and (fut := self._pending.get((index, command))) and not fut.done():
            fut.set_result(is_on)

    async def _request(self, command: int, on: bool = False) -> bool:
        async with self._lock:
            for _ in range(TRIES):
                if self._transport is None:
                    raise ConnectionError("socket is not open")
                index = random.randint(1, 0xFFFE)
                fut = asyncio.get_running_loop().create_future()
                self._pending[(index, command)] = fut
                try:
                    self._transport.sendto(
                        build(self.mac, self.device_type, index, command, on),
                        (self.host, PORT),
                    )
                    return await asyncio.wait_for(fut, TIMEOUT)
                except TimeoutError:
                    continue
                finally:
                    self._pending.pop((index, command), None)
        raise TimeoutError(f"no reply from {self.host} after {TRIES} tries")

    async def get_state(self) -> bool:
        return await self._request(CMD_GET)

    async def set_state(self, on: bool) -> bool:
        """Switch the relay, then read back the real state."""
        await self._request(CMD_SET, on)
        return await self._request(CMD_GET)
