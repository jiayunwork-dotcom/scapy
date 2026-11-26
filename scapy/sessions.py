# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information

"""
Sessions: decode flow of packets when sniffing
"""

from collections import defaultdict, deque
import socket
import struct

from scapy.config import conf
from scapy.data import MTU
from scapy.error import log_runtime
from scapy.packet import Packet
from scapy.pton_ntop import inet_pton
from scapy.utils import CaptureSource

# Typing imports
from typing import (
    Any,
    Callable,
    DefaultDict,
    Deque,
    Dict,
    Iterator,
    List,
    Optional,
    Tuple,
    Type,
    cast,
    TYPE_CHECKING,
)
from scapy.compat import Self
if TYPE_CHECKING:
    from scapy.supersocket import SuperSocket


class DefaultSession(object):
    """Default session: no stream decoding"""

    def __init__(self, supersession: Optional[Self] = None):
        if supersession and not isinstance(supersession, DefaultSession):
            supersession = supersession()
        self.supersession = supersession

    def process(self, pkt: Packet) -> Optional[Packet]:
        """
        Called to pre-process the packet
        """
        # Optionally handle supersession
        if self.supersession:
            return self.supersession.process(pkt)
        return pkt

    def recv(self, sock: 'SuperSocket') -> Iterator[Packet]:
        """
        Will be called by sniff() to ask for a packet
        """
        pkt = sock.recv()
        if not pkt:
            return
        try:
            pkt = self.process(pkt)
        except Exception as ex:
            log_runtime.warning(
                "%s processing failed with '%s'. Skipping." % (
                    type(self),
                    ex,
                )
            )
            if conf.debug_dissector:
                raise
            if pkt is not None:
                yield pkt
            return
        if pkt:
            yield pkt


class IPSession(DefaultSession):
    """Defragment IP packets 'on-the-flow'.

    Usage:
    >>> sniff(session=IPSession)
    """

    def __init__(self, *args, **kwargs):
        # type: (*Any, **Any) -> None
        DefaultSession.__init__(self, *args, **kwargs)
        self.fragments = defaultdict(list)  # type: DefaultDict[Tuple[Any, ...], List[Packet]]  # noqa: E501

    def process(self, packet: Packet) -> Optional[Packet]:
        from scapy.layers.inet import BadFragments, IP, _defrag_ip_pkt
        if not packet:
            return None
        if IP not in packet:
            return packet
        try:
            return _defrag_ip_pkt(packet, self.fragments)[1]  # type: ignore
        except BadFragments:
            return None


class StringBuffer(object):
    """StringBuffer is an object used to re-order data received during
    a TCP transmission.

    Each TCP fragment contains a sequence number, which marks
    (relatively to the first sequence number) the index of the data contained
    in the fragment.

    If a TCP fragment is missed, this class will fill the missing space with
    zeros.

    :param max_gap: the largest missing range that will be zero-filled, in bytes.
        A sequence number far from the data already buffered would otherwise
        allocate the whole distance. Defaults to MTU.
    """

    def __init__(self, max_gap: int = MTU) -> None:
        self.content = bytearray(b"")
        self.content_len = 0
        self.noff = 0  # negative offset
        self.incomplete = []  # type: List[Tuple[int, int]]
        self.max_gap = max_gap

    def append(self, data: bytes, seq: Optional[int] = None) -> None:
        if not data:
            return
        data_len = len(data)
        if seq is None:
            seq = self.content_len
        seq = seq - 1 - self.noff
        if seq < 0:
            # Data is located before the start of the current buffer
            # (e.g. the first fragment was missing)
            if -seq - data_len > self.max_gap:
                log_runtime.warning(
                    "Dropped data further than allowed per 'max_gap'."
                )
                return
            self.content = bytearray(b"\x00" * (-seq)) + self.content
            self.content_len += (-seq)
            self.noff += seq
            seq = 0
        if seq + data_len > self.content_len:
            # Data is located after the end of the current buffer
            if seq - self.content_len > self.max_gap:
                log_runtime.warning(
                    "Dropped data further than allowed per 'max_gap'."
                )
                return
            self.content += b"\x00" * (seq - self.content_len + data_len)
            # As data was missing, mark it.
            # self.incomplete.append((self.content_len, seq))
            self.content_len = seq + data_len
            assert len(self.content) == self.content_len
        # XXX removes empty space marker.
        # for ifrag in self.incomplete:
        #     if [???]:
        #         self.incomplete.remove([???])
        memoryview(self.content)[seq:seq + data_len] = data

    def shiftleft(self, i: int) -> None:
        self.content = self.content[i:]
        self.content_len -= i

    def full(self):
        # type: () -> bool
        # Should only be true when all missing data was filled up,
        # (or there never was missing data)
        return bool(self)

    def clear(self):
        # type: () -> None
        self.__init__()  # type: ignore

    def __bool__(self):
        # type: () -> bool
        return bool(self.content_len)
    __nonzero__ = __bool__

    def __len__(self):
        # type: () -> int
        return self.content_len

    def __bytes__(self):
        # type: () -> bytes
        return bytes(self.content)

    def __str__(self):
        # type: () -> str
        return cast(str, self.__bytes__())


class TCPReassemblySource(object):
    """A captured frame that supplied part of a disputed TCP range.

    ``frame`` is the 1-based ordinal processed by the session.  Without a
    capture filter, this is the frame number in the offline file.
    """

    __slots__ = (
        "frame",
        "payload",
        "sequence_start",
        "sequence_end",
        "segment_sequence",
        "timestamp",
        "capture_source",
    )

    def __init__(
        self,
        frame,  # type: int
        payload,  # type: bytes
        sequence_start,  # type: int
        sequence_end,  # type: int
        segment_sequence=None,  # type: Optional[int]
        timestamp=None,  # type: Optional[float]
        capture_source=None,  # type: Optional[CaptureSource]
    ):
        # type: (...) -> None
        self.frame = frame
        self.payload = payload
        self.sequence_start = sequence_start
        self.sequence_end = sequence_end
        self.segment_sequence = segment_sequence
        self.timestamp = timestamp
        self.capture_source = capture_source

    def to_dict(self):
        # type: () -> Dict[str, Any]
        return {
            "frame": self.frame,
            "payload": self.payload,
            "sequence_start": self.sequence_start,
            "sequence_end": self.sequence_end,
            "segment_sequence": self.segment_sequence,
            "timestamp": self.timestamp,
            "capture_source": (
                None
                if self.capture_source is None
                else self.capture_source.to_dict()
            ),
        }

    def __repr__(self):
        # type: () -> str
        origin = (
            ""
            if self.capture_source is None
            else " source=%r" % self.capture_source.summary()
        )
        return (
            "TCPReassemblySource(frame=%r, sequence=[%r, %r), payload=%r%s)"
            % (
                self.frame,
                self.sequence_start,
                self.sequence_end,
                self.payload,
                origin,
            )
        )


class TCPReassemblyDiagnostic(object):
    """An unresolved or resolved gap/conflict in one TCP direction.

    Byte offsets are zero-based application-data offsets after the SYN.
    Relative TCP sequence numbers treat the direction's SYN as zero, so the
    first application-data byte has relative sequence number one.
    """

    __slots__ = (
        "kind",
        "state",
        "src",
        "sport",
        "dst",
        "dport",
        "isn",
        "start",
        "end",
        "sources",
        "reason",
        "resolved_by",
        "capture_source",
    )

    def __init__(
        self,
        kind,  # type: str
        state,  # type: str
        src,  # type: str
        sport,  # type: int
        dst,  # type: str
        dport,  # type: int
        isn,  # type: Optional[int]
        start,  # type: int
        end,  # type: int
        sources=None,  # type: Optional[List[TCPReassemblySource]]
        reason=None,  # type: Optional[str]
        resolved_by=None,  # type: Optional[int]
        capture_source=None,  # type: Optional[CaptureSource]
    ):
        # type: (...) -> None
        self.kind = kind
        self.state = state
        self.src = src
        self.sport = sport
        self.dst = dst
        self.dport = dport
        self.isn = isn
        self.start = start
        self.end = end
        self.sources = sources or []  # type: List[TCPReassemblySource]
        self.reason = reason
        self.resolved_by = resolved_by
        self.capture_source = capture_source

    @property
    def direction(self):
        # type: () -> str
        return "%s:%s -> %s:%s" % (
            self.src,
            self.sport,
            self.dst,
            self.dport,
        )

    @property
    def connection(self):
        # type: () -> str
        first = (self.src, self.sport)
        second = (self.dst, self.dport)
        if first <= second:
            left, right = first, second
        else:
            left, right = second, first
        return "%s:%s <-> %s:%s" % (left[0], left[1], right[0], right[1])

    @property
    def relative_start(self):
        # type: () -> int
        return self.start + 1

    @property
    def relative_end(self):
        # type: () -> int
        return self.end + 1

    @property
    def sequence_start(self):
        # type: () -> Optional[int]
        return None if self.isn is None else self.isn + 1 + self.start

    @property
    def sequence_end(self):
        # type: () -> Optional[int]
        return None if self.isn is None else self.isn + 1 + self.end

    def to_dict(self):
        # type: () -> Dict[str, Any]
        return {
            "kind": self.kind,
            "state": self.state,
            "connection": self.connection,
            "direction": self.direction,
            "src": self.src,
            "sport": self.sport,
            "dst": self.dst,
            "dport": self.dport,
            "isn": self.isn,
            "start": self.start,
            "end": self.end,
            "relative_start": self.relative_start,
            "relative_end": self.relative_end,
            "sequence_start": self.sequence_start,
            "sequence_end": self.sequence_end,
            "reason": self.reason,
            "resolved_by": self.resolved_by,
            "sources": [source.to_dict() for source in self.sources],
            "capture_source": (
                None
                if self.capture_source is None
                else self.capture_source.to_dict()
            ),
        }

    def summary(self):
        # type: () -> str
        result = (
            "%s %s %s app-bytes=[%d,%d) rel-seq=[%d,%d)"
            % (
                self.state,
                self.kind,
                self.direction,
                self.start,
                self.end,
                self.relative_start,
                self.relative_end,
            )
        )
        if self.capture_source is not None:
            result += " source=%s" % self.capture_source.summary()
        if self.reason:
            result += " reason=%r" % self.reason
        for source in self.sources:
            result += " source-frame=%d payload=%r" % (
                source.frame,
                source.payload,
            )
        return result

    def __repr__(self):
        # type: () -> str
        return "<TCPReassemblyDiagnostic %s>" % self.summary()


class _TCPAmbiguousFlow(object):
    """Captured byte window for one direction in ambiguity='report' mode."""

    def __init__(self, ident, src, sport, dst, dport, source=None,
                 max_span=65536):
        # type: (bytes, str, int, str, int, Optional[CaptureSource], int) -> None
        self.ident = ident
        self.src = src
        self.sport = sport
        self.dst = dst
        self.dport = dport
        # Capture point (file/section/interface) this flow belongs to.
        # Once set, packets from another capture point are never mixed in,
        # even if their TCP 5-tuple and sequence numbers are identical.
        self.source = source
        self.max_span = max_span
        self.isn = None  # type: Optional[int]
        self.consumed = 0
        self.data = bytearray()
        self.known = bytearray()
        self.disputed = bytearray()
        self.frames = []  # type: List[int]
        self.frame_meta = {}  # type: Dict[int, Tuple[int, Optional[float]]]
        self.metadata = {}  # type: Dict[str, Any]
        self.expected_end = None  # type: Optional[int]
        self.fin_end = None  # type: Optional[int]
        self.rst_seen = False
        self.fin_seen = False

    def set_syn(self, isn):
        # type: (int) -> None
        if self.isn is None:
            self.isn = isn

    def add(
        self,
        seq,
        payload,
        frame,
        frame_sequence=None,
        timestamp=None,
    ):
        # type: (int, bytes, int, Optional[int], Optional[float]) -> List[Tuple[int, int, int, bytes, int, bytes]]  # noqa: E501
        if not payload:
            return []
        if self.isn is None:
            # The supported offline starting point is the SYN. This fallback
            # keeps direct callers usable when only the first data segment is
            # supplied.
            self.isn = seq - 1
        start = seq - self.isn - 1
        end = start + len(payload)
        if end <= self.consumed:
            return []
        if start < self.consumed:
            payload = payload[self.consumed - start:]
            start = self.consumed
            end = start + len(payload)
        if start < 0:
            payload = payload[-start:]
            start = 0
            end = len(payload)
        if end - self.consumed > self.max_span:
            raise ValueError(
                "Unconsumed TCP sequence span exceeds %d bytes" % self.max_span
            )
        index = start - self.consumed
        needed = end - self.consumed
        if needed > len(self.data):
            extra = needed - len(self.data)
            self.data.extend(b"\x00" * extra)
            self.known.extend(b"\x00" * extra)
            self.disputed.extend(b"\x00" * extra)
            self.frames.extend([0] * extra)

        conflicts = []  # type: List[Tuple[int, int, int, bytes, int, bytes]]
        conflict_start = None  # type: Optional[int]
        conflict_frame_a = 0

        def close_conflict(stop):
            # type: (int) -> None
            nonlocal conflict_start, conflict_frame_a
            if conflict_start is None:
                return
            abs_start = start + conflict_start
            abs_end = start + stop
            left = abs_start - self.consumed
            right = abs_end - self.consumed
            conflicts.append((
                abs_start,
                abs_end,
                conflict_frame_a,
                bytes(self.data[left:right]),
                frame,
                payload[conflict_start:stop],
            ))
            conflict_start = None
            conflict_frame_a = 0

        for offset, value in enumerate(payload):
            position = index + offset
            if self.known[position]:
                frame_a = self.frames[position]
                if value != self.data[position] and not self.disputed[position]:
                    if (
                        conflict_start is not None
                        and frame_a != conflict_frame_a
                    ):
                        close_conflict(offset)
                    if conflict_start is None:
                        conflict_start = offset
                        conflict_frame_a = frame_a
                    self.disputed[position] = 1
                else:
                    close_conflict(offset)
            else:
                close_conflict(offset)
                self.data[position] = value
                self.known[position] = 1
                self.frames[position] = frame
                if frame not in self.frame_meta:
                    self.frame_meta[frame] = (
                        seq if frame_sequence is None else frame_sequence,
                        timestamp,
                    )
        close_conflict(len(payload))
        return conflicts

    def safe_prefix(self):
        # type: () -> Tuple[bytes, int]
        gap = self.known.find(b"\x00")
        conflict = self.disputed.find(b"\x01")
        length = len(self.data)
        if gap != -1:
            length = min(length, gap)
        if conflict != -1:
            length = min(length, conflict)
        return bytes(self.data[:length]), length

    def first_conflict(self):
        # type: () -> Optional[int]
        position = self.disputed.find(b"\x01")
        if position == -1:
            return None
        return self.consumed + position

    def has_conflict(self, start, end):
        # type: (int, int) -> bool
        left = max(0, start - self.consumed)
        right = max(left, end - self.consumed)
        return self.disputed.find(b"\x01", left, right) != -1

    def captured(self, start, end):
        # type: (int, int) -> bool
        left = start - self.consumed
        right = end - self.consumed
        return (
            left >= 0
            and right <= len(self.known)
            and self.known.find(b"\x00", left, right) == -1
        )

    def advance(self, length):
        # type: (int) -> None
        if length <= 0:
            return
        if length > len(self.data):
            raise ValueError("Cannot advance past captured TCP data")
        del self.data[:length]
        del self.known[:length]
        del self.disputed[:length]
        del self.frames[:length]
        self.consumed += length
        self.expected_end = None

    def prune_frame_meta(self):
        # type: () -> None
        live_frames = set(self.frames)
        self.frame_meta = {
            frame: meta
            for frame, meta in self.frame_meta.items()
            if frame in live_frames
        }

    def missing_ranges(self, end=None):
        # type: (Optional[int]) -> List[Tuple[int, int]]
        window_end = self.consumed + len(self.known)
        target = window_end if end is None else end
        if target <= self.consumed:
            return []
        limit = target - self.consumed
        search_end = min(limit, len(self.known))
        ranges = []  # type: List[Tuple[int, int]]
        position = 0
        while position < search_end:
            gap_start = self.known.find(b"\x00", position, search_end)
            if gap_start == -1:
                break
            gap_end = self.known.find(b"\x01", gap_start, search_end)
            if gap_end == -1:
                gap_end = search_end
            ranges.append((
                self.consumed + gap_start,
                self.consumed + gap_end,
            ))
            position = gap_end
        if limit > len(self.known):
            ranges.append((window_end, target))
        return ranges


def streamcls(cls: Type[Packet]) -> Callable[
    [bytes, Dict[str, Any], Dict[str, Any]],
    Optional[Packet],
]:
    """
    Wraps a class for use when dissecting streams.
    """
    if hasattr(cls, "tcp_reassemble"):
        return cls.tcp_reassemble  # type: ignore
    else:
        # There is no tcp_reassemble. Just dissect the packet
        return lambda data, *_: data and cls(data)


def _capture_source_hash(key):
    # type: (Tuple[Any, ...]) -> int
    """Deterministic 64-bit FNV-1a hash of a CaptureSource identity key.

    Unlike Python's salted ``hash()`` this is stable across processes, which
    keeps the bytes built by ``_get_ident()`` reproducible.  A hash collision
    cannot cause cross-source merging on its own: flows additionally store
    their CaptureSource and reject packets coming from another one.
    """
    digest = 0xCBF29CE484222325
    for part in key:
        if isinstance(part, str):
            raw = part.encode("utf-8", "surrogateescape")
        else:
            raw = struct.pack("!q", part)
        for byte in raw:
            digest ^= byte
            digest = (digest * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return digest


class TCPSession(IPSession):
    """A Session that reconstructs TCP streams.

    NOTE: this has the same effect as wrapping a real socket.socket into StreamSocket,
    but for all concurrent TCP streams (can be used on pcaps or sniffed sessions).

    NOTE: only protocols that implement a ``tcp_reassemble`` function will be processed
    by this session. Other protocols will not be reconstructed.

    DEV: implement a class-function `tcp_reassemble` in your Packet class::

        @classmethod
        def tcp_reassemble(cls, data, metadata, session):
            # data = the reassembled data from the same request/flow
            # metadata = empty dictionary, that can be used to store data
            #            during TCP reassembly
            # session = a dictionary proper to the bidirectional TCP session,
            #           that can be used to store anything
            [...]
            # If the packet is available, return it. Otherwise don't.
            # Whenever you return a packet, the buffer will be discarded.
            return pkt
            # Otherwise, maybe store stuff in metadata, and return None,
            # as you need additional data.
            return None

    For more details and a real example, see:
    https://scapy.readthedocs.io/en/latest/usage.html#how-to-use-tcpsession-to-defragment-tcp-packets

    :param app: Whether the socket is on application layer = has no TCP
                layer. This is identical to StreamSocket so only use this if your
                underlying source of data isn't a socket.socket.
    :param ambiguity: When set to ``"report"``, do not zero-fill missing TCP
                sequence ranges. Only contiguous, undisputed captured bytes are
                passed to application reassembly, and gap/conflict diagnostics
                are made available through ``diagnostics`` and ``finish()``.
                The initial implementation supports non-wrapping IPv4 TCP flows
                captured from the SYN, without IP fragments, with at most 65536
                unconsumed sequence bytes per direction.
    """

    def __init__(self, app=False, ambiguity=None, *args, **kwargs):
        # type: (bool, Optional[str], *Any, **Any) -> None
        if ambiguity is not None and ambiguity != "report":
            raise ValueError("ambiguity must be None or 'report'")
        if ambiguity == "report" and app:
            raise ValueError(
                "ambiguity='report' requires TCP sequence numbers and "
                "therefore cannot be combined with app=True"
            )
        super(TCPSession, self).__init__(*args, **kwargs)
        self.app = app
        self.ambiguity = ambiguity
        self.diagnostics = []  # type: List[TCPReassemblyDiagnostic]
        self._frame_number = 0
        self._finished = False
        self._ambiguous_flows = {}  # type: Dict[bytes, _TCPAmbiguousFlow]
        self._ambiguous_outputs = deque()  # type: Deque[Packet]
        if app:
            self.data = StringBuffer()
            self.metadata = {}  # type: Dict[str, Any]
            self.session = {}  # type: Dict[str, Any]
        else:
            # The StringBuffer() is used to build a global
            # string from fragments and their seq nulber
            self.tcp_frags = defaultdict(
                lambda: (StringBuffer(), {})
            )  # type: DefaultDict[bytes, Tuple[StringBuffer, Dict[str, Any]]]
            self.tcp_sessions = defaultdict(
                dict
            )  # type: DefaultDict[bytes, Dict[str, Any]]
        # Setup stopping dissection condition
        from scapy.layers.inet import TCP
        self.stop_dissection_after = TCP

    def _get_source(self, pkt):
        # type: (Packet) -> Optional[CaptureSource]
        """Capture point (file/section/interface) the packet was read from.

        Packets that did not come from an offline reader carry no source;
        they all share the ``None`` capture point, which preserves the
        historical behavior for live and hand-built packet streams.
        """
        return getattr(pkt, "capture_source", None)

    def _get_ident(self, pkt, session=False):
        # type: (Packet, bool) -> bytes
        underlayer = pkt["TCP"].underlayer
        af = socket.AF_INET6 if "IPv6" in pkt else socket.AF_INET
        src = underlayer and inet_pton(af, underlayer.src) or b""
        dst = underlayer and inet_pton(af, underlayer.dst) or b""
        source = self._get_source(pkt)
        # Prefix the TCP identity with the capture point so that identical
        # streams seen on distinct interfaces, sections or files are never
        # merged.  A deterministic 64-bit hash keeps the ident compact while
        # staying reproducible within and across runs; collisions only merge
        # capture points and are treated below via explicit source checks.
        if source is not None:
            source_prefix = b"S" + struct.pack(
                "!Q",
                _capture_source_hash(source.key),
            )
        else:
            source_prefix = b"N"
        if session:
            # Bidirectional
            def xor(x, y):
                # type: (bytes, bytes) -> bytes
                return bytes(a ^ b for a, b in zip(x, y))
            return source_prefix + struct.pack(
                "!4sH", xor(src, dst), pkt.dport ^ pkt.sport
            )
        else:
            # Uni-directional
            return source_prefix + src + dst + struct.pack(
                "!HH", pkt.dport, pkt.sport
            )

    def _strip_padding(self, pkt: Packet) -> Optional[bytes]:
        """Strip the packet of any padding, and return the padding.
        """
        if isinstance(pkt, conf.padding_layer):
            return cast(bytes, pkt.load)
        pad = pkt.getlayer(conf.padding_layer)
        if pad is not None and pad.underlayer is not None:
            # strip padding
            del pad.underlayer.payload
            return cast(bytes, pad.load)
        return None

    def process(self,
                pkt: Packet,
                cls: Optional[Type[Packet]] = None) -> Optional[Packet]:
        """Process each packet: matches the TCP seq/ack numbers
        to follow the TCP streams, and orders the fragments.
        """
        packet = None  # type: Optional[Packet]
        if self.app:
            # Special mode: Application layer. Use on top of TCP
            self.data.append(bytes(pkt))
            if cls is None and not isinstance(pkt, bytes):
                cls = pkt.__class__
            if "tcp_reassemble" in self.metadata:
                tcp_reassemble = self.metadata["tcp_reassemble"]
            elif cls is not None:
                self.metadata["tcp_reassemble"] = tcp_reassemble = streamcls(cls)
            else:
                return None
            if self.data.full():
                min_len = self.metadata.get("tcp_min_len")
                if min_len is None or len(self.data) >= min_len:
                    self.metadata.pop("tcp_min_len", None)
                    packet = tcp_reassemble(
                        bytes(self.data),
                        self.metadata,
                        self.session,
                    )
            if packet:
                padding = self._strip_padding(packet)
                if padding:
                    # There is remaining data for the next payload.
                    self.data.shiftleft(len(self.data) - len(padding))
                    # Skip full-padding
                    if isinstance(packet, conf.padding_layer):
                        return None
                else:
                    # No padding (data) left. Clear
                    self.data.clear()
                self.metadata.clear()
                return packet
            return None

        if self.ambiguity == "report":
            self._frame_number += 1

        _pkt = super(TCPSession, self).process(pkt)
        if _pkt is None:
            return None
        else:  # Python 3.8 := would be nice
            pkt = _pkt

        from scapy.layers.inet import IP, TCP
        if not pkt:
            return None
        if TCP not in pkt:
            return pkt
        pay = pkt[TCP].payload
        new_data = pay.original
        # Match packets by a unique TCP identifier
        ident = self._get_ident(pkt)
        tcp_session = self.tcp_sessions[self._get_ident(pkt, True)]
        if self.ambiguity == "report":
            return self._process_ambiguous(
                pkt,
                ident,
                tcp_session,
                self._frame_number,
            )
        data, metadata = self.tcp_frags[ident]
        # Handle TCP sequence numbers
        seq = pkt[TCP].seq
        if "seq" not in metadata:
            metadata["seq"] = seq
        if "next_seq" in metadata and seq < metadata["next_seq"]:
            # Retransmitted data (that we already returned)
            new_data = new_data[metadata["next_seq"] - seq:]
            if not new_data:
                return None
            seq = metadata["next_seq"]
        # Let's guess which class is going to be used
        if "pay_class" not in metadata:
            metadata["pay_class"] = pay_class = pkt[TCP].guess_payload_class(new_data)
            metadata["tcp_reassemble"] = tcp_reassemble = streamcls(pay_class)
        else:
            tcp_reassemble = metadata["tcp_reassemble"]

        if pay:
            # Get a relative sequence number for a storage purpose
            relative_seq = metadata.get("relative_seq", None)
            if relative_seq is None:
                relative_seq = metadata["relative_seq"] = seq - 1
            seq = seq - relative_seq
            # Add the data to the buffer
            noff = data.noff
            data.append(new_data, seq)
            if data.noff != noff:
                # The negative offset has changed => data was prepended.
                # this means that our estimate min length may be wrong.
                metadata.pop("tcp_min_len", None)

        # Check TCP FIN or TCP RESET
        if pkt[TCP].flags.F or pkt[TCP].flags.R:
            metadata["tcp_end"] = True
        elif not pay:
            # If there's no payload and the stream isn't ending, ignore.
            return pkt

        # In case any app layer protocol requires it,
        # allow the parser to inspect TCP PSH flag
        if pkt[TCP].flags.P:
            metadata["tcp_psh"] = True
        # XXX TODO: check that no empty space is missing in the buffer.
        # XXX Currently, if a TCP fragment was missing, we won't notice it.
        if data.full():
            min_len = metadata.get("tcp_min_len")
            if min_len is None or len(data) >= min_len:
                # Reassemble using all previous packets
                metadata["original"] = pkt
                metadata["ident"] = ident
                metadata.pop("tcp_min_len", None)
                packet = tcp_reassemble(
                    bytes(data),
                    metadata,
                    tcp_session
                )
        # Stack the result on top of the previous frames
        if packet:
            if "seq" in metadata:
                pkt[TCP].seq = metadata["seq"]
            # Clear TCP reassembly metadata
            metadata.clear()
            # Check for padding
            padding = self._strip_padding(packet)
            while padding:
                # There is remaining data for the next payload.
                full_length = data.content_len - len(padding)
                metadata["relative_seq"] = relative_seq + full_length
                data.shiftleft(full_length)
                # There might be a sub-payload hidden in the padding
                sub_packet = tcp_reassemble(
                    bytes(data),
                    metadata,
                    tcp_session
                )
                if sub_packet:
                    packet.add_payload(sub_packet)
                    padding = self._strip_padding(sub_packet)
                else:
                    break
            else:
                # No padding (data) left. Clear
                data.clear()
                del self.tcp_frags[ident]
            # Minimum next seq
            metadata["next_seq"] = pkt[TCP].seq + len(new_data)
            # Skip full-padding
            if isinstance(packet, conf.padding_layer):
                return None
            # Rebuild resulting packet
            if pay:
                pay.underlayer.remove_payload()
            if IP in pkt:
                pkt[IP].len = None
                pkt[IP].chksum = None
            pkt = pkt / packet
            pkt.wirelen = None
            # Keep the capture point on the reassembled result so its origin
            # remains traceable after the offline reader is closed.
            pkt.capture_source = self._get_source(pkt)
            return pkt
        return None

    def _get_ambiguous_flow(self, pkt, ident, source):
        # type: (Packet, bytes, Optional[CaptureSource]) -> _TCPAmbiguousFlow
        flow = self._ambiguous_flows.get(ident)
        if flow is not None:
            if flow.source != source:
                # The TCP-level ident collided across capture points (e.g.
                # an FNV-1a collision).  Never merge them: start a separate
                # flow under a collision-suffixed ident.
                ident = self._disambiguate_ident(ident, source)
                flow = self._ambiguous_flows.get(ident)
            if flow is not None:
                return flow
        tcp = pkt["TCP"]
        underlayer = tcp.underlayer
        src = str(getattr(underlayer, "src", ""))
        dst = str(getattr(underlayer, "dst", ""))
        sport = int(tcp.sport)
        dport = int(tcp.dport)
        flow = _TCPAmbiguousFlow(
            ident,
            src,
            sport,
            dst,
            dport,
            source=source,
        )
        self._ambiguous_flows[ident] = flow
        return flow

    def _disambiguate_ident(self, ident, source):
        # type: (bytes, Optional[CaptureSource]) -> bytes
        """Build a collision-free flow ident for a collided capture point."""
        suffix = 1
        while True:
            candidate = ident + b"\x00C" + struct.pack("!I", suffix)
            existing = self._ambiguous_flows.get(candidate)
            if existing is None or existing.source == source:
                return candidate
            suffix += 1

    def _add_conflict_diagnostics(
        self,
        flow,
        isn,
        conflicts,
        current_sequence,
        current_timestamp,
    ):
        # type: (_TCPAmbiguousFlow, int, List[Tuple[int, int, int, bytes, int, bytes]], int, Optional[float]) -> None  # noqa: E501
        for start, end, frame_a, data_a, frame_b, data_b in conflicts:
            sequence_start = isn + 1 + start
            sequence_end = isn + 1 + end
            meta_a = flow.frame_meta.get(frame_a)
            sources = [
                TCPReassemblySource(
                    frame_a,
                    data_a,
                    sequence_start,
                    sequence_end,
                    segment_sequence=meta_a[0] if meta_a else None,
                    timestamp=meta_a[1] if meta_a else None,
                    capture_source=flow.source,
                ),
                TCPReassemblySource(
                    frame_b,
                    data_b,
                    sequence_start,
                    sequence_end,
                    segment_sequence=current_sequence,
                    timestamp=current_timestamp,
                    capture_source=flow.source,
                ),
            ]
            self.diagnostics.append(
                TCPReassemblyDiagnostic(
                    "conflict",
                    "open",
                    flow.src,
                    flow.sport,
                    flow.dst,
                    flow.dport,
                    isn,
                    start,
                    end,
                    sources=sources,
                    reason="different retransmitted payload",
                    capture_source=flow.source,
                )
            )

    def _update_content_length_end(self, flow, data):
        # type: (_TCPAmbiguousFlow, bytes) -> None
        header_end = data.find(b"\r\n\r\n")
        if header_end == -1:
            flow.expected_end = None
            return
        try:
            from scapy.layers.http import HTTP

            parsed = HTTP(data)
            length = getattr(parsed, "Content_Length", None)
            if length is None:
                flow.expected_end = None
                return
            length = int(length)
        except (TypeError, ValueError) as ex:
            log_runtime.debug("Invalid HTTP Content-Length: %s", ex)
            flow.expected_end = None
            return
        flow.expected_end = flow.consumed + header_end + 4 + length

    def _wrap_ambiguous_packet(self, pkt, app_packet, isn, message_start,
                               source):
        # type: (Packet, Packet, int, int, Optional[CaptureSource]) -> Packet
        from scapy.layers.inet import IP, TCP

        outer = pkt.copy()
        outer[TCP].remove_payload()
        outer[TCP].seq = isn + 1 + message_start
        if IP in outer:
            outer[IP].len = None
            outer[IP].chksum = None
        outer = outer / app_packet
        outer.wirelen = None
        # The reassembled message only contains bytes captured at this
        # capture point; stamp it so the origin survives after the reader
        # (and therefore the input file) has been closed.
        outer.capture_source = source
        return outer

    def _quarantine_conflicted_message(self, flow):
        # type: (_TCPAmbiguousFlow) -> bool
        """Skip a fully captured Content-Length message containing a conflict.

        The message is not returned to the application.  Its clean headers are
        still sufficient to find the following message boundary, so later
        undisputed messages can continue to be analyzed.
        """
        conflict = flow.first_conflict()
        end = flow.expected_end
        if conflict is None or end is None:
            return False
        length = end - flow.consumed
        if length <= 0:
            return False
        if not flow.has_conflict(flow.consumed, end):
            return False
        if flow.has_conflict(end, end + flow.max_span):
            # The dispute crosses the declared message boundary.  Resync is
            # not safe without choosing one of the disputed versions.
            return False
        if not flow.captured(flow.consumed, end):
            return False
        flow.advance(length)
        flow.metadata.clear()
        flow.prune_frame_meta()
        return True

    def _http_packet_is_complete(self, packet, data):
        # type: (Packet, bytes) -> bool
        try:
            from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
        except ImportError:
            return True
        if not isinstance(packet, HTTP):
            return True
        message = packet.payload
        if not isinstance(message, (HTTPRequest, HTTPResponse)):
            # HTTP.tcp_reassemble() returns an incompletely dissected prefix
            # as HTTP/Raw.  In ambiguity mode, never report that as a message.
            return False
        length = getattr(packet, "Content_Length", None)
        if length is None:
            return True
        try:
            length = int(length)
        except (TypeError, ValueError):
            return False
        header_end = data.find(b"\r\n\r\n")
        return header_end != -1 and len(data) >= header_end + 4 + length

    def _pump_ambiguous(self, pkt, ident, flow, tcp_session):
        # type: (Packet, bytes, _TCPAmbiguousFlow, Dict[str, Any]) -> None
        from scapy.layers.inet import TCP

        while True:
            data, data_len = flow.safe_prefix()
            if not data:
                return
            metadata = flow.metadata
            min_len = metadata.get("tcp_min_len")
            if min_len is not None and data_len < min_len:
                return
            metadata.pop("tcp_min_len", None)
            if "tcp_reassemble" not in metadata:
                pay_class = pkt[TCP].guess_payload_class(data)
                metadata["pay_class"] = pay_class
                metadata["tcp_reassemble"] = streamcls(pay_class)
            tcp_reassemble = metadata["tcp_reassemble"]
            metadata["original"] = pkt
            metadata["ident"] = ident
            packet = tcp_reassemble(data, metadata, tcp_session)
            if packet is not None and not self._http_packet_is_complete(
                packet,
                data,
            ):
                # HTTP can provisionally return a partial header as HTTP/Raw
                # or derive a zero Content-Length before the terminating
                # CRLF.  Do not retain its provisional detect_end/http_end.
                flow.metadata.clear()
                packet = None
            if packet is None:
                self._update_content_length_end(flow, data)
                if self._quarantine_conflicted_message(flow):
                    continue
                return

            padding = self._strip_padding(packet)
            http_end = metadata.get("http_end")
            if padding is not None:
                message_len = data_len - len(padding)
            elif isinstance(http_end, int):
                message_len = http_end
            else:
                message_len = data_len
            if message_len <= 0 or message_len > data_len:
                message_len = data_len

            message_start = flow.consumed
            flow.advance(message_len)
            flow.metadata.clear()
            flow.prune_frame_meta()
            wrapped = self._wrap_ambiguous_packet(
                pkt,
                packet,
                flow.isn if flow.isn is not None else 0,
                message_start,
                flow.source,
            )
            self._ambiguous_outputs.append(wrapped)

    def _process_ambiguous(self, pkt, ident, tcp_session, frame_number):
        # type: (Packet, bytes, Dict[str, Any], int) -> Optional[Packet]
        from scapy.layers.inet import TCP

        source = self._get_source(pkt)
        flow = self._get_ambiguous_flow(pkt, ident, source)
        ident = flow.ident
        tcp = pkt[TCP]
        seq = int(tcp.seq)
        timestamp = getattr(pkt, "time", None)
        try:
            timestamp_value = None if timestamp is None else float(timestamp)
        except (TypeError, ValueError):
            timestamp_value = None

        flags = tcp.flags
        if flags.S:
            flow.set_syn(seq)
        if flow.isn is None:
            flow.set_syn(seq - 1)
        isn = flow.isn if flow.isn is not None else seq - 1

        payload = bytes(tcp.payload.original or b"")
        sequence_offset = 1 if flags.S else 0
        if payload:
            conflicts = flow.add(
                seq + sequence_offset,
                payload,
                frame_number,
                frame_sequence=seq,
                timestamp=timestamp_value,
            )
            self._add_conflict_diagnostics(
                flow,
                isn,
                conflicts,
                seq,
                timestamp_value,
            )

        if flags.F:
            flow.fin_seen = True
            flow.fin_end = (
                seq + sequence_offset + len(payload) - (isn + 1)
            )
        if flags.R:
            flow.rst_seen = True
        if flags.P:
            flow.metadata["tcp_psh"] = True

        self._pump_ambiguous(pkt, ident, flow, tcp_session)
        if self._ambiguous_outputs:
            return self._ambiguous_outputs.popleft()
        return None

    def finish(self):
        # type: () -> List[TCPReassemblyDiagnostic]
        """Finish offline input and record ranges still missing or disputed."""
        if self.ambiguity != "report":
            return []
        if not self._finished:
            self._finished = True
            for flow in self._ambiguous_flows.values():
                window_end = flow.consumed + len(flow.data)
                target = window_end
                if flow.expected_end is not None:
                    target = max(target, flow.expected_end)
                if flow.fin_end is not None:
                    target = max(target, flow.fin_end)
                for start, end in flow.missing_ranges(target):
                    self.diagnostics.append(
                        TCPReassemblyDiagnostic(
                            "missing",
                            "open",
                            flow.src,
                            flow.sport,
                            flow.dst,
                            flow.dport,
                            flow.isn,
                            start,
                            end,
                            reason="byte range absent from capture at finish",
                            capture_source=flow.source,
                        )
                    )
        return [
            diagnostic
            for diagnostic in self.diagnostics
            if diagnostic.state == "open"
        ]

    def recv(self, sock: 'SuperSocket') -> Iterator[Packet]:
        """
        Will be called by sniff() to ask for a packet
        """
        pkt = sock.recv(stop_dissection_after=self.stop_dissection_after)
        _orig = pkt
        # Now handle TCP reassembly
        if self.app:
            while pkt is not None:
                try:
                    pkt = self.process(pkt)
                except Exception as ex:
                    log_runtime.warning(
                        "%s processing failed with '%s'. Aborting." % (
                            type(self),
                            ex,
                        )
                    )
                    if conf.debug_dissector:
                        raise
                    return None
                if pkt:
                    yield pkt
                    # keep calling process as there might be more
                    pkt = b""  # type: ignore
        else:
            try:
                pkt = self.process(pkt)  # type: ignore
            except Exception as ex:
                log_runtime.warning(
                    "%s processing failed with '%s'. Skipping." % (
                        type(self),
                        ex,
                    )
                )
                if conf.debug_dissector:
                    raise
                if _orig is not None:
                    yield _orig
                return None
            if pkt:
                yield pkt
            if self.ambiguity == "report":
                while self._ambiguous_outputs:
                    yield self._ambiguous_outputs.popleft()
        return None
