#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build multi-interface / multi-section PCAPNG fixtures from raw blocks.

Scapy's own :class:`~scapy.utils.RawPcapNgWriter` only emits one section and
keys interfaces by their names, so it cannot express two interfaces that share
a name or a second Section Header Block.  This module writes the PCAPNG blocks
directly (little-endian, linktype Ethernet) and is intentionally independent
of the reader code under test.
"""

import struct

# PCAPNG block types
BT_SHB = 0x0A0D0D0A
BT_IDB = 0x00000001
BT_EPB = 0x00000006

# Linktype Ethernet
DLT_EN10MB = 1


def _pad4(data):
    # type: (bytes) -> bytes
    return data + b"\x00" * ((-len(data)) % 4)


def _option(code, value):
    # type: (int, bytes) -> bytes
    return struct.pack("<HH", code, len(value)) + _pad4(value)


def _block(block_type, body):
    # type: (int, bytes) -> bytes
    total = 12 + len(body)
    return (
        struct.pack("<II", block_type, total)
        + body
        + struct.pack("<I", total)
    )


def shb():
    # type: () -> bytes
    # Little-endian section: the Byte-Order Magic appears on disk in the
    # reverse of its canonical 0x1A2B3C4D order, which tells the reader to
    # decode the rest as little endian.
    body = b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1)
    return _block(BT_SHB, body)


def idb(ifname=None, snaplen=262144):
    # type: (str, int) -> bytes
    # Block body: 2-byte LinkType, 2-byte Reserved, 4-byte SnapLen
    body = struct.pack("<HHI", DLT_EN10MB, 0, snaplen)
    if ifname is not None:
        # if_name option (code 2) + end-of-options (code 0)
        body += _option(2, ifname.encode("utf-8")) + struct.pack("<HH", 0, 0)
    return _block(BT_IDB, body)


def epb(interface_id, timestamp_us, packet_bytes):
    # type: (int, int, bytes) -> bytes
    caplen = len(packet_bytes)
    padded = _pad4(packet_bytes)
    body = struct.pack(
        "<IIIII",
        interface_id,
        timestamp_us >> 32,
        timestamp_us & 0xFFFFFFFF,
        caplen,
        caplen,
    ) + padded
    return _block(BT_EPB, body)


class PcapNgFixture(object):
    """Accumulates blocks; every :meth:`new_section` opens a fresh section."""

    def __init__(self):
        self._blocks = []  # type: list
        self.section = -1
        self.interfaces = []  # type: list
        self.new_section()

    def new_section(self):
        # type: () -> None
        self._blocks.append(shb())
        self.section += 1
        self.interfaces = []

    def add_interface(self, ifname=None):
        # type: (str) -> int
        interface_id = len(self.interfaces)
        self.interfaces.append(ifname)
        self._blocks.append(idb(ifname))
        return interface_id

    def add_packet(self, interface_id, timestamp_us, packet):
        # type: (int, int, bytes) -> None
        self._blocks.append(epb(interface_id, timestamp_us, bytes(packet)))

    def write(self, path):
        # type: (str) -> str
        with open(path, "wb") as handle:
            handle.write(b"".join(self._blocks))
        return path
