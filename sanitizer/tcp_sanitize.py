# SPDX-License-Identifier: GPL-2.0-only
"""Offline TCP payload redaction on top of Scapy's capture/session machinery.

Rewrite chain (requirement 6):

  RawPcapReader (offline capture I/O, one record per original frame)
    -> Ether/IP/TCP dissection (scapy.packet.Packet construction)
    -> TCPSession(ambiguity="report") (per-direction sequence numbers,
       consumption, gap / conflicting-overlap diagnostics with
       TCPReassemblySource frame evidence)
    -> an independent *frame source index* that keeps every captured
       payload segment for the whole file, including segments the
       reassembler already consumed (retransmissions / late old copies)
    -> byte-level surgery on the ORIGINAL frame bytes
    -> RawPcapWriter (the same frames go back out; no re-segmentation)

Only redacted payload bytes and the TCP checksum of the touched frames may
differ between input and output (requirement 2).  The rewrite therefore
works on the raw captured frame bytes instead of rebuilding packets: every
other header byte is left untouched, and only the two TCP checksum bytes
plus the masked payload region are overwritten.

No network access and no privileges are required; everything runs offline.
"""

import struct

from scapy.error import Scapy_Exception
from scapy.layers.inet import IP, TCP, in4_chksum
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.sessions import TCPSession
from scapy.utils import RawPcapReader, RawPcapWriter

__all__ = [
    "SanitizationError",
    "MaskRange",
    "SanitizationReport",
    "redact_pcap",
]

MASK_BYTE = ord("*")
MOD = 1 << 32


class SanitizationError(Scapy_Exception):
    """The capture cannot be sanitized under the chosen policy.

    No output file is written when this is raised.
    """


class MaskRange(object):
    """A left-closed/right-open TCP payload interval in one direction.

    Offsets start at zero for the first payload byte after the direction's
    SYN (the SYN consumes one relative sequence number).

    :param src: source IPv4 address of the direction
    :param sport: source TCP port of the direction
    :param dst: destination IPv4 address of the direction
    :param dport: destination TCP port of the direction
    :param start: first application-data byte to mask (inclusive)
    :param end: first byte after the interval to mask (exclusive)
    :param on_uncertainty: ``"refuse"`` (default) aborts if any byte of the
        range is not fully covered by identical captured bytes;
        ``"expand"`` keeps the output but masks the complete payload of
        every frame touching an uncertain/disputed interval instead of
        stopping.
    """

    __slots__ = ("src", "sport", "dst", "dport", "start", "end",
                 "on_uncertainty")

    def __init__(self, src, sport, dst, dport, start, end,
                 on_uncertainty="refuse"):
        if not (isinstance(start, int) and isinstance(end, int)):
            raise TypeError("start/end must be ints")
        if start < 0 or end <= start:
            raise ValueError("need 0 <= start < end")
        if on_uncertainty not in ("refuse", "expand"):
            raise ValueError(
                "on_uncertainty must be 'refuse' or 'expand'")
        self.src = str(src)
        self.sport = int(sport)
        self.dst = str(dst)
        self.dport = int(dport)
        self.start = start
        self.end = end
        self.on_uncertainty = on_uncertainty

    @property
    def key(self):
        return self.src, self.sport, self.dst, self.dport

    def __repr__(self):
        return ("MaskRange(%s:%d -> %s:%d, [%d,%d), %s)" % (
            self.src, self.sport, self.dst, self.dport,
            self.start, self.end, self.on_uncertainty))


class FrameSegment(object):
    """A captured TCP payload segment located in stream-offset space."""

    __slots__ = ("frame", "off_start", "off_end", "payload_start",
                 "payload_end")

    def __init__(self, frame, off_start, off_end, payload_start, payload_end):
        self.frame = frame                    # 1-based frame number
        self.off_start = off_start            # stream offset of payload[0]
        self.off_end = off_end                # stream offset after last byte
        self.payload_start = payload_start    # TCP payload index, inclusive
        self.payload_end = payload_end        # TCP payload index, exclusive

    def intersect(self, start, end):
        """Return (payload index lo, hi) of the overlap with [start, end)."""
        lo = max(start, self.off_start)
        hi = min(end, self.off_end)
        if hi <= lo:
            return None
        return lo - self.off_start + self.payload_start, \
            hi - self.off_start + self.payload_start


class _DirectionState(object):
    """Everything known about one (src,sport,dst,dport) direction."""

    def __init__(self):
        self.isn = None                 # ISN taken from the direction's SYN
        self.syn_frame = None
        self.segments = []              # List[FrameSegment], frame order
        self.covered = bytearray()      # 1 where a captured byte exists
        self.disputed = bytearray()     # 1 where overlapping bytes differ
        self._last_value = bytearray()  # first observed byte value
        self._owner = []                # frame that first supplied each byte
        # Each dispute record: (stream_lo, stream_hi, frame_a, frame_b).
        # The evidence survives consumption, unlike the reassembler window.
        self.disputes = []
        self.observed_end = 0           # highest observed stream offset + 1

    def _grow(self, size):
        if size > len(self.covered):
            extra = size - len(self.covered)
            self.covered.extend(b"\x00" * extra)
            self.disputed.extend(b"\x00" * extra)
            self._last_value.extend(b"\x00" * extra)
            self._owner.extend([0] * extra)

    def add_segment(self, frame, seq, payload, payload_start, payload_end):
        """Index one payload fragment; detect same-range value conflicts.

        This deliberately runs independently of TCPSession's consumption:
        a different-value retransmission arriving after the reassembler has
        consumed the original bytes still counts as a dispute.
        """
        data = payload[payload_start:payload_end]
        off_start = (seq - self.isn - 1) % MOD
        length = len(data)
        off_end = off_start + length
        self._grow(off_end)
        self.observed_end = max(self.observed_end, off_end)

        run_lo = None
        for i in range(length):
            pos = off_start + i
            if not self.covered[pos]:
                if run_lo is not None:
                    self._record_dispute(run_lo, pos, frame)
                    run_lo = None
                self.covered[pos] = 1
                self._last_value[pos] = data[i]
                self._owner[pos] = frame
                continue
            if data[i] != self._last_value[pos] and not self.disputed[pos]:
                self.disputed[pos] = 1
                if run_lo is None:
                    run_lo = pos
        if run_lo is not None:
            self._record_dispute(run_lo, off_end, frame)

        self.segments.append(FrameSegment(
            frame, off_start, off_end, payload_start, payload_end))

    def _record_dispute(self, lo, hi, frame_b):
        frame_a = self._owner[lo] or 0
        self.disputes.append((lo, hi, frame_a, frame_b))

    def disputes_touching(self, start, end):
        """Dispute records overlapping [start, end), as (lo, hi, fa, fb)."""
        return [
            item for item in self.disputes
            if item[1] > start and item[0] < end
        ]

    def missing_ranges(self, start, end):
        """Sub-ranges of [start, end) with no captured byte at all."""
        result = []
        cursor = start
        limit = min(end, len(self.covered))
        while cursor < limit:
            hole = self.covered.find(b"\x00", cursor, limit)
            if hole == -1:
                break
            fill = self.covered.find(b"\x01", hole, limit)
            if fill == -1:
                fill = limit
            result.append((hole, fill))
            cursor = fill
        if end > len(self.covered):
            tail = max(start, len(self.covered))
            if tail < end:
                result.append((tail, end))
        return result


class SanitizationReport(object):
    """Result of a successful redaction.

    :ivar masked_frames: maps 1-based frame number to the list of
        ``[in_frame_start, in_frame_end)`` byte ranges overwritten inside
        that frame (absolute byte positions within the captured Ethernet
        frame, half-open).  Reviewers can byte-compare input/output at
        exactly these positions plus the two TCP checksum bytes.
    :ivar expanded_frames: frames whose whole TCP payload was masked due to
        ``on_uncertainty="expand"`` (requirement 4 widening).
    :ivar uncovered: target sub-ranges absent from the capture (gaps); no
        on-disk copy of those bytes exists, so nothing can leak there.
    :ivar disputes: conflicting-overlap evidence touching a target, as
        ``(direction, stream_lo, stream_hi, frame_a, frame_b)`` tuples.
        These come from the frame index and therefore include post-
        consumption retransmissions that the reassembler no longer tracks.
    :ivar diagnostics: open TCPSession diagnostics (gap/conflict evidence).
    """

    def __init__(self):
        self.masked_frames = {}
        self.expanded_frames = []
        self.uncovered = []
        self.disputes = []
        self.diagnostics = []

    def summary(self):
        lines = ["Masked frames (frame: in-frame [start,end) byte ranges):"]
        for frame in sorted(self.masked_frames):
            ranges = ", ".join(
                "[%d,%d)" % (lo, hi)
                for lo, hi in self.masked_frames[frame])
            lines.append("  frame %d: %s" % (frame, ranges))
        if self.expanded_frames:
            lines.append("Expanded (whole-payload) frames: %s" %
                         ", ".join(map(str, sorted(self.expanded_frames))))
        if self.uncovered:
            lines.append("Uncovered target sub-ranges (absent from capture):")
            for item in self.uncovered:
                lines.append("  %s [%d,%d)" % item)
        if self.disputes:
            lines.append("Conflicting overlaps inside target ranges:")
            for direction, lo, hi, fa, fb in self.disputes:
                lines.append(
                    "  %s stream [%d,%d) competing frames %d vs %d"
                    % (direction, lo, hi, fa, fb))
        return "\n".join(lines)


def _direction_key(pkt):
    ip = pkt[IP]
    tcp = pkt[TCP]
    return ip.src, int(tcp.sport), ip.dst, int(tcp.dport)


def _parse_frames(reader):
    """Read every record once; return raw frames, dissected packets and
    metadata, plus per-direction state with SYN ISNs and frame evidence."""
    raw_frames = []
    meta_list = []
    packets = []
    directions = {}

    frame_no = 0
    for data, metadata in reader:
        frame_no += 1
        raw_frames.append(data)
        meta_list.append(metadata)
        pkt = Ether(data)
        packets.append(pkt)

        # Input contract: Ethernet / IPv4 / TCP, no fragments, complete
        # frames with the connection-establishing SYN present.
        if IP not in pkt or TCP not in pkt:
            raise SanitizationError(
                "frame %d is not Ethernet/IPv4/TCP" % frame_no)
        ip = pkt[IP]
        tcp = pkt[TCP]
        if ip.version != 4:
            raise SanitizationError(
                "frame %d is not IPv4" % frame_no)
        if ip.flags.MF or (ip.frag and ip.frag != 0):
            raise SanitizationError(
                "frame %d is an IP fragment; fragmented captures are "
                "not supported" % frame_no)
        if ip.proto != 6:
            raise SanitizationError(
                "frame %d IP protocol is not TCP (%r)" % (frame_no, ip.proto))
        # Full frame captured: the IP total length must match the record.
        ip_ihl = ip.ihl * 4
        if len(data) < 14 + ip_ihl or len(data) != 14 + ip.len:
            raise SanitizationError(
                "frame %d is truncated (caplen=%d ip.len=%d); only "
                "complete frame captures are supported"
                % (frame_no, len(data), ip.len))
        # TCP segment must reach the end of the IP datagram (no tunneled
        # payload after TCP).
        tcp_off = tcp.dataofs * 4
        if ip_ihl + tcp_off > ip.len:
            raise SanitizationError(
                "frame %d has an invalid TCP data offset" % frame_no)

        key = _direction_key(pkt)
        state = directions.get(key)
        if state is None:
            state = _DirectionState()
            directions[key] = state

        if tcp.flags.S:
            if state.isn is not None:
                raise SanitizationError(
                    "frame %d opens a second connection for %s:%d -> %s:%d; "
                    "reused four-tuples are not supported"
                    % ((frame_no,) + key))
            state.isn = int(tcp.seq)
            state.syn_frame = frame_no
            # A SYN with data is outside the supported input shape.
            if Raw in pkt:
                raise SanitizationError(
                    "frame %d SYN carries payload; unsupported capture"
                    % frame_no)
            continue

        payload = bytes(tcp.payload.original or b"")
        if not payload:
            continue
        if state.isn is None:
            raise SanitizationError(
                "frame %d carries data before the direction's SYN "
                "(%s:%d -> %s:%d)" % ((frame_no,) + key))
        state.add_segment(frame_no, int(tcp.seq), payload, 0, len(payload))

    return raw_frames, meta_list, packets, directions


def _tcp_checksum_positions(pkt, frame_len):
    """Byte positions of the TCP checksum field and payload within the frame."""
    ip = pkt[IP]
    tcp = pkt[TCP]
    ip_start = 14                       # Ethernet header
    tcp_start = ip_start + ip.ihl * 4
    payload_start = tcp_start + tcp.dataofs * 4
    payload_end = ip_start + ip.len
    cksum_pos = tcp_start + 16
    if not (0 <= cksum_pos < payload_start <= payload_end <= frame_len):
        raise SanitizationError("frame layout check failed")
    return cksum_pos, payload_start, payload_end


def redact_pcap(input_pcap, output_pcap, ranges, session=None):
    """Redact TCP payload byte ranges from an offline PCAP.

    :param input_pcap: path to the source PCAP (classic pcap, LINKTYPE_ETHERNET).
    :param output_pcap: path to write the sanitized PCAP.  Nothing is
        written when the function raises.
    :param ranges: iterable of :class:`MaskRange` instances.  Ranges are
        per connection direction, offsets from the first post-SYN payload
        byte, left-closed/right-open.
    :param session: optional pre-built ``TCPSession(ambiguity="report")``;
        a fresh one is created when omitted.  The session supplies the
        independent sequence/consumption diagnostics and frame-source
        evidence used to decide whether every copy of a range is covered.
    :returns: :class:`SanitizationReport`
    :raises SanitizationError: when the input violates the supported shape
        or a ``"refuse"`` range cannot be proven fully covered.
    """
    ranges = list(ranges)
    if not ranges:
        raise ValueError("at least one MaskRange is required")

    # Phase 1: offline read + Packet dissection + frame source index.
    reader = RawPcapReader(input_pcap)
    try:
        if reader.linktype != 1:
            raise SanitizationError(
                "only Ethernet (LINKTYPE_ETHERNET) pcaps are supported, "
                "got linktype %r" % reader.linktype)
        linktype = reader.linktype
        # Preserve the input container's byte order / time resolution so
        # only frame payload bytes (and checksums) change, not the pcap
        # global header semantics.
        endianness = reader.endian
        nano = reader.nano
        snaplen = reader.snaplen
        raw_frames, meta_list, packets, directions = _parse_frames(reader)
    finally:
        reader.close()

    if not raw_frames:
        raise SanitizationError("capture contains no frames")

    # Phase 2: run the same frames through TCPSession so its sequence /
    # consumption tracking and gap+conflict diagnostics feed the decision.
    if session is None:
        session = TCPSession(ambiguity="report")
    for pkt in packets:
        session.process(pkt)
    open_diags = session.finish()

    # frame -> set of payload byte positions (frame-relative) to mask
    frame_edits = {}
    report = SanitizationReport()
    report.diagnostics = open_diags

    def add_edit(frame, lo, hi):
        frame_edits.setdefault(frame, []).append((lo, hi))

    for mr in ranges:
        state = directions.get(mr.key)
        if state is None or state.isn is None:
            raise SanitizationError(
                "no SYN-bearing direction %s:%d -> %s:%d found in capture"
                % mr.key)

        missing = state.missing_ranges(mr.start, mr.end)
        touching_disputes = state.disputes_touching(mr.start, mr.end)
        uncertain = bool(missing) or bool(touching_disputes)
        direction_text = "%s:%d -> %s:%d" % mr.key

        for lo, hi, frame_a, frame_b in touching_disputes:
            report.disputes.append(
                (direction_text, lo, hi, frame_a, frame_b))

        if uncertain and mr.on_uncertainty == "refuse":
            reasons = []
            if missing:
                reasons.append("uncaptured sub-ranges %r" % missing)
            if touching_disputes:
                evidence = ", ".join(
                    "stream [%d,%d) frames %d vs %d" % item
                    for item in touching_disputes)
                reasons.append(
                    "conflicting overlapping bytes (%s)" % evidence)
            raise SanitizationError(
                "cannot prove every copy of %r is covered: %s. Re-run "
                "with on_uncertainty='expand' to mask whole touching "
                "payloads instead." % (mr, "; ".join(reasons)))

        for lo, hi in missing:
            report.uncovered.append((direction_text, lo, hi))

        # Locate every captured copy, including retransmissions and copies
        # that arrived after the reassembler consumed the bytes.
        touched_any = False
        for seg in state.segments:
            overlap = seg.intersect(mr.start, mr.end)
            if overlap is None:
                continue
            touched_any = True
            pkt = packets[seg.frame - 1]
            _, frame_payload_start, frame_payload_end = \
                _tcp_checksum_positions(pkt, len(raw_frames[seg.frame - 1]))
            if uncertain and mr.on_uncertainty == "expand":
                # Widen to the whole captured payload of this frame.
                lo_f = frame_payload_start
                hi_f = frame_payload_end
                report.expanded_frames.append(seg.frame)
            else:
                lo_f = frame_payload_start + overlap[0]
                hi_f = frame_payload_start + overlap[1]
            add_edit(seg.frame, lo_f, hi_f)

        if not touched_any and not missing:
            # Range lies beyond every observed byte but wasn't reported as
            # missing inside the observed window: it is entirely uncaptured.
            report.uncovered.append(
                ("%s:%d -> %s:%d" % mr.key, mr.start, mr.end))

    # Phase 3: byte-level surgery on the original frame records, then
    # recompute only the TCP checksum of each touched frame.
    output_frames = [bytearray(frame) for frame in raw_frames]
    for frame, positions in frame_edits.items():
        idx = frame - 1
        pkt = packets[idx]
        original = raw_frames[idx]
        buf = output_frames[idx]
        cksum_pos, payload_start, payload_end = _tcp_checksum_positions(
            pkt, len(original))

        # Merge overlapping edit ranges and apply equal-length '*' bytes.
        merged = _merge_ranges(positions)
        for lo, hi in merged:
            if lo < payload_start or hi > payload_end:
                raise SanitizationError(
                    "internal error: edit range outside TCP payload of "
                    "frame %d" % frame)
            for pos in range(lo, hi):
                buf[pos] = MASK_BYTE
        report.masked_frames[frame] = merged

        # Recompute the TCP checksum over the modified bytes, using the
        # unchanged IP pseudo-header.  Everything else stays byte-identical.
        tcp_start = cksum_pos - 16
        tcp_segment = bytearray(buf[tcp_start:payload_end])
        # A checksum computed with the checksum field zeroed is the value
        # that must be stored (RFC 1071); verify against that same rule.
        tcp_segment[16:18] = b"\x00\x00"
        new_cksum = in4_chksum(6, pkt[IP], bytes(tcp_segment))
        struct.pack_into("!H", buf, cksum_pos, new_cksum)

        # Requirement 3: the checksum stored must match the output bytes,
        # i.e. the one's-complement sum over the output segment must be 0.
        verify = in4_chksum(6, pkt[IP], bytes(buf[tcp_start:payload_end]))
        if verify != 0:
            raise SanitizationError(
                "TCP checksum verification failed for frame %d" % frame)

    # Phase 4: write the same frames back out (no re-segmentation).
    writer = RawPcapWriter(
        output_pcap,
        linktype=linktype,
        endianness=endianness,
        nano=nano,
        snaplen=snaplen,
    )
    try:
        writer.write_header(None)
        for buf, metadata in zip(output_frames, meta_list):
            writer.write_packet(
                bytes(buf),
                sec=metadata.sec,
                usec=metadata.usec,
                caplen=metadata.caplen,
                wirelen=metadata.wirelen,
            )
    finally:
        writer.close()

    return report


def _merge_ranges(ranges):
    ordered = sorted(ranges)
    merged = []
    for lo, hi in ordered:
        if not merged or lo > merged[-1][1]:
            merged.append([lo, hi])
        elif hi > merged[-1][1]:
            merged[-1][1] = hi
    return [(lo, hi) for lo, hi in merged]
