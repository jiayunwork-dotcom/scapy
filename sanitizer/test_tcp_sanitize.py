#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Terminal coverage for tcp_sanitize.redact_pcap with hand-built packets.

Every PCAP here is synthesized in memory and written to a scratch directory;
no interface is opened, no packet is sent, no privileges are needed.

Re-run from the repository root::

    PYTHONPATH=/workspace python3 -I /workspace/sanitizer/test_tcp_sanitize.py

The script exits non-zero on the first failed check and prints a PASS/FAIL
line per requirement (1..7) plus per-scenario details.
"""

import os
import shutil
import struct
import sys
import tempfile

sys.path.insert(0, "/workspace")

from scapy.layers.inet import IP, TCP, IPOption_RR, in4_chksum
from scapy.layers.l2 import Ether
from scapy.packet import Raw, Padding
from scapy.utils import RawPcapReader, RawPcapWriter, wrpcap

from sanitizer.tcp_sanitize import (
    MaskRange,
    SanitizationError,
    redact_pcap,
)

PASS = 0
FAIL = 0
SCRATCH = tempfile.mkdtemp(prefix="tcp-sanitize-data-")


def check(label, condition, detail=""):
    global PASS, FAIL
    if condition:
        PASS += 1
        print("  [ok] %s %s" % (label, detail))
    else:
        FAIL += 1
        print("  [FAIL] %s %s" % (label, detail))


def section(title):
    print("\n=== %s ===" % title)


class FlowBuilder(object):
    """Builds frames of one Ethernet/IPv4/TCP connection with explicit seqs."""

    def __init__(self, c2s=("10.0.0.1", 4000, "10.0.0.2", 80, 1000),
                 s2c=("10.0.0.2", 80, "10.0.0.1", 4000, 5000)):
        self.c2s = c2s
        self.s2c = s2c
        self.frames = []
        self._handshake()

    def _frame(self, src, sport, dst, dport, seq, payload=b"",
               flags="PA", ack=None):
        seq %= (1 << 32)
        if ack is not None:
            ack %= (1 << 32)
        pkt = (
            Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
            / IP(src=src, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, ack=ack, flags=flags)
        )
        if payload:
            pkt = pkt / Raw(load=payload)
        self.frames.append(pkt)
        return len(self.frames)

    def _handshake(self):
        c = self.c2s
        s = self.s2c
        self._frame(c[0], c[1], c[2], c[3], c[4], flags="S")
        self._frame(s[0], s[1], s[2], s[3], s[4], flags="SA",
                    ack=c[4] + 1)
        self._frame(c[0], c[1], c[2], c[3], c[4] + 1, flags="A",
                    ack=s[4] + 1)

    def cdata(self, offset, payload, flags="PA"):
        """Client data at application offset (0 = first post-SYN byte)."""
        c = self.c2s
        return self._frame(c[0], c[1], c[2], c[3],
                           c[4] + 1 + offset, payload, flags=flags,
                           ack=self.s2c[4] + 1)

    def sdata(self, offset, payload, flags="PA"):
        s = self.s2c
        return self._frame(s[0], s[1], s[2], s[3],
                           s[4] + 1 + offset, payload, flags=flags,
                           ack=self.c2s[4] + 1)

    def write(self, name):
        path = os.path.join(SCRATCH, name)
        wrpcap(path, self.frames)
        return path


def read_raw(path):
    records = []
    with RawPcapReader(path) as reader:
        for data, meta in reader:
            records.append((data, meta))
    return records


def tcp_payload_bounds(frame):
    pkt = Ether(frame)
    ip = pkt[IP]
    tcp = pkt[TCP]
    start = 14 + ip.ihl * 4 + tcp.dataofs * 4
    end = 14 + ip.len
    return start, end, pkt


def diff_positions(a, b):
    return [i for i in range(min(len(a), len(b))) if a[i] != b[i]]


# ---------------------------------------------------------------------------
# Scenario A: precise input — multi-packet secret, retransmission, both dirs
# ---------------------------------------------------------------------------
section("Scenario A: precise masking across packets, retransmit, both dirs")
b = FlowBuilder()
# Client stream (22 bytes): "AAAAA" + secret "SECRET123456" (12) + "CCCCC"
cstream = b"AAAAA" + b"SECRET123456" + b"CCCCC"
f_c1 = b.cdata(0, cstream[0:10])          # frame 4:  AAAAASECRE
f_c2 = b.cdata(10, cstream[10:22])        # frame 5:  T123456CCCCC
# Late retransmission of bytes [3,11), AFTER the reassembler consumed them.
f_c3 = b.cdata(3, cstream[3:11])          # frame 6:  ASECRET1 (8 bytes)
# Server stream: secret "TOPSECRET" at offset 4
sstream = b"ZZZZ" + b"TOPSECRET" + b"QQ"
f_s1 = b.sdata(0, sstream[0:7])           # frame 7: ZZZZTOP
f_s2 = b.sdata(7, sstream[7:])            # frame 8: SECRETQQ
src_pcap = b.write("scenario_a.pcap")
before = read_raw(src_pcap)

ranges = [
    MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 5, 17),   # client secret
    MaskRange("10.0.0.2", 80, "10.0.0.1", 4000, 4, 13),   # server secret
]
out_pcap = os.path.join(SCRATCH, "scenario_a_out.pcap")
report = redact_pcap(src_pcap, out_pcap, ranges)
after = read_raw(out_pcap)
print(report.summary())

# Req 5: report lists the exact frames and in-frame byte ranges.
expected_frames = {f_c1, f_c2, f_c3, f_s1, f_s2}
check("5: report frames", set(report.masked_frames) == expected_frames,
      detail="got %s" % sorted(report.masked_frames))

# Req 2: only payload bytes + TCP checksum bytes may change; same frame count.
check("2: frame count preserved", len(before) == len(after))
changed_frames = set()
for idx, ((da, ma), (db, mb)) in enumerate(zip(before, after), start=1):
    check("2: record meta unchanged %d" % idx, ma == mb)
    check("2: frame length unchanged %d" % idx, len(da) == len(db))
    positions = diff_positions(da, db)
    if positions:
        changed_frames.add(idx)
        pstart, pend, pkt = tcp_payload_bounds(da)
        cksum = 14 + pkt[IP].ihl * 4 + 16
        allowed = set(range(pstart, pend)) | {cksum, cksum + 1}
        check("2: only payload+chksum differ in frame %d" % idx,
              set(positions) <= allowed,
              detail="unexpected %s" % sorted(set(positions) - allowed))
    else:
        check("2: untouched frame %d byte-identical" % idx, True)
check("2: exactly the five payload-bearing frames changed",
      changed_frames == expected_frames,
      detail="got %s" % sorted(changed_frames))

# Req 1: every captured copy of the secret is '*' of equal length.
out_pkts = [Ether(d) for d, _ in after]
def payload_of(frame_no):
    return bytes(out_pkts[frame_no - 1][TCP].payload.original or b"")

check("1: f_c1 masked region", payload_of(f_c1) == b"AAAAA*****",
      detail=repr(payload_of(f_c1)))
check("1: f_c2 masked region", payload_of(f_c2) == b"*******CCCCC",
      detail=repr(payload_of(f_c2)))
check("1: late retransmit f_c3", payload_of(f_c3) == b"AA******",
      detail=repr(payload_of(f_c3)))
check("1: f_s1 masked region", payload_of(f_s1) == b"ZZZZ***",
      detail=repr(payload_of(f_s1)))
check("1: f_s2 masked region", payload_of(f_s2) == b"******QQ",
      detail=repr(payload_of(f_s2)))
# No secret substring survives anywhere in the output.
joined_out = b"".join(d for d, _ in after)
for secret in (b"SECRET123456", b"TOPSECRET"):
    check("1: secret %r absent from all frames" % secret,
          secret not in joined_out)
# Original secrets exist in the captured stream (split across frames, which
# is exactly the cross-packet case under test). Reassemble per direction.
def reassemble(records, key):
    buf = {}
    isn = None
    for data, _ in records:
        pkt = Ether(data)
        k = (pkt[IP].src, int(pkt[TCP].sport), pkt[IP].dst, int(pkt[TCP].dport))
        if k != key:
            continue
        if pkt[TCP].flags.S:
            isn = int(pkt[TCP].seq)
            continue
        pay = bytes(pkt[TCP].payload.original or b"")
        base = (int(pkt[TCP].seq) - isn - 1) % (1 << 32)
        for i, byte in enumerate(pay):
            buf[base + i] = byte
    return bytes(buf[i] for i in range(max(buf) + 1)) if buf else b""

c_in_stream = reassemble(before, ("10.0.0.1", 4000, "10.0.0.2", 80))
s_in_stream = reassemble(before, ("10.0.0.2", 80, "10.0.0.1", 4000))
check("test sanity: client secret present across frames",
      b"SECRET123456" in c_in_stream, detail=repr(c_in_stream))
check("test sanity: server secret present across frames",
      b"TOPSECRET" in s_in_stream, detail=repr(s_in_stream))
# And after redaction the reassembled streams hold only stars in range.
c_out_stream = reassemble(after, ("10.0.0.1", 4000, "10.0.0.2", 80))
s_out_stream = reassemble(after, ("10.0.0.2", 80, "10.0.0.1", 4000))
check("1: reassembled client stream redacted",
      c_out_stream == b"AAAAA" + b"*" * 12 + b"CCCCC",
      detail=repr(c_out_stream))
check("1: reassembled server stream redacted",
      s_out_stream == b"ZZZZ" + b"*" * 9 + b"QQ",
      detail=repr(s_out_stream))

# Req 3: every touched frame's TCP checksum verifies over output bytes.
for frame_no in sorted(changed_frames):
    d = after[frame_no - 1][0]
    pstart, pend, pkt = tcp_payload_bounds(d)
    tcp_start = 14 + pkt[IP].ihl * 4
    ok = in4_chksum(6, pkt[IP], d[tcp_start:pend]) == 0
    check("3: checksum verifies frame %d" % frame_no, ok)
# And untouched frames keep their original checksum bytes.
for idx in range(len(before)):
    if idx + 1 not in changed_frames:
        da = before[idx][0]
        db = after[idx][0]
        pkt = Ether(da)
        cpos = 14 + pkt[IP].ihl * 4 + 16
        check("3: checksum untouched frame %d" % (idx + 1),
              da[cpos:cpos + 2] == db[cpos:cpos + 2])

# Req 7: precise input masks only the interval — neighboring bytes survive.
check("7: neighbor bytes survive (client)",
      payload_of(f_c1).startswith(b"AAAAA")
      and payload_of(f_c2).endswith(b"CCCCC"))
check("7: neighbor bytes survive (server)",
      payload_of(f_s1).startswith(b"ZZZZ")
      and payload_of(f_s2).endswith(b"QQ"))

# Req 5: reviewer can byte-trace every reported range against actual diffs.
for frame_no, ranges_rep in report.masked_frames.items():
    d_a, d_b = before[frame_no - 1][0], after[frame_no - 1][0]
    pstart, pend, pkt = tcp_payload_bounds(d_a)
    cpos = 14 + pkt[IP].ihl * 4 + 16
    expected_diff = set()
    for lo, hi in ranges_rep:
        expected_diff.update(range(lo, hi))
    expected_diff.update((cpos, cpos + 1))
    check("5: reported ranges match byte diff frame %d" % frame_no,
          diff_positions(d_a, d_b) == sorted(expected_diff))


# ---------------------------------------------------------------------------
# Scenario B: out-of-order delivery (hole filled later), no loss
# ---------------------------------------------------------------------------
section("Scenario B: out-of-order segments, hole filled")
b = FlowBuilder()
stream = b"0123456789ABCDEF"                       # 16 client bytes
b.cdata(0, stream[0:6])                            # frame 4 [0,6)
b.cdata(10, stream[10:16])                         # frame 5 [10,16), hole [6,10)
f_fill = b.cdata(6, stream[6:10])                 # frame 6 fills hole
src = b.write("scenario_b.pcap")
out = os.path.join(SCRATCH, "scenario_b_out.pcap")
rep = redact_pcap(src, out,
                  [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 4, 12)])
pk = [Ether(d) for d, _ in read_raw(out)]
check("B: three frames touched",
      set(rep.masked_frames) == {4, 5, 6}, detail=str(sorted(rep.masked_frames)))
check("B: frame4", bytes(pk[3][TCP].payload) == b"0123**")
check("B: frame5 only overlap [10,12) masked",
      bytes(pk[4][TCP].payload) == b"**CDEF")
check("B: fill frame", bytes(pk[5][TCP].payload) == b"****")


# ---------------------------------------------------------------------------
# Scenario C: unrecoverable gap inside the secret -> refuse by default
# ---------------------------------------------------------------------------
section("Scenario C: gap inside target, refuse policy")
b = FlowBuilder()
stream = b"PREFIXSECRETGAP"
b.cdata(0, stream[0:9])            # frame 4 [0,9): PREFIXSEC
# missing [9,12): "RET"
b.cdata(12, stream[12:])           # frame 5 [12,15): GAP
src = b.write("scenario_c.pcap")
out = os.path.join(SCRATCH, "scenario_c_out.pcap")
try:
    redact_pcap(src, out,
                [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 6, 13)])
    check("4: refuse on gap", False)
except SanitizationError as ex:
    check("4: refuse on gap", True, detail=str(ex)[:70])
check("4: no output file written on refusal", not os.path.exists(out))

# Expand policy: output produced, whole payloads of touching frames masked,
# gap explicitly reported.
rep = redact_pcap(
    src, out,
    [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 6, 13,
               on_uncertainty="expand")])
pk = [Ether(d) for d, _ in read_raw(out)]
check("4: expand output exists", os.path.exists(out))
check("4: expanded frames recorded",
      sorted(rep.expanded_frames) == [4, 5], detail=str(rep.expanded_frames))
check("4: frame4 fully masked", bytes(pk[3][TCP].payload) == b"*********")
check("4: frame5 fully masked", bytes(pk[4][TCP].payload) == b"***")
check("4: uncovered gap reported",
      rep.uncovered == [("10.0.0.1:4000 -> 10.0.0.2:80", 9, 12)],
      detail=str(rep.uncovered))
check("4: only two frames changed", set(rep.masked_frames) == {4, 5})


# ---------------------------------------------------------------------------
# Scenario D: conflicting (different-value) overlapping retransmission
# ---------------------------------------------------------------------------
section("Scenario D: conflicting overlap inside target")
b = FlowBuilder()
stream = b"HELLO-ORIGINAL-WORLD"
b.cdata(0, stream[0:14])                       # frame 4 [0,14)
evil = b"HELLO-INJECTED!!"                    # different bytes over [0,14)
b.cdata(0, evil)                               # frame 5: conflicting retrans
b.cdata(14, stream[14:])                       # frame 6
src = b.write("scenario_d.pcap")
out = os.path.join(SCRATCH, "scenario_d_out.pcap")
# Target [8,16) sits across the disputed region -> cannot pick one copy.
try:
    redact_pcap(src, out,
                [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 8, 16)])
    check("4: refuse on conflict", False)
except SanitizationError as ex:
    check("4: refuse on conflict", True, detail=str(ex)[:70])
check("4: no output on conflict refusal", not os.path.exists(out))

# Expand: both copies' full payloads get masked, conflict bytes cannot leak.
rep = redact_pcap(
    src, out,
    [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 8, 16,
               on_uncertainty="expand")])
raws = [d for d, _ in read_raw(out)]
pk = [Ether(d) for d in raws]
check("4: conflict copies both fully masked",
      bytes(pk[3][TCP].payload) == b"*" * 14
      and bytes(pk[4][TCP].payload) == b"*" * 16)
# frame 6 holds stream offsets [14,21) (7 bytes); only [14,16) is in range,
# and those bytes are themselves disputed -> whole payload gets widened.
check("4: post-conflict frame widened (touches dispute)",
      bytes(pk[5][TCP].payload) == b"*" * 6,
      detail=repr(bytes(pk[5][TCP].payload)))
joined = b"".join(raws)
check("4: neither original nor injected value leaks",
      b"ORIGINAL" not in joined and b"INJECTED" not in joined)
check("4: all three touching frames reported expanded",
      sorted(rep.expanded_frames) == [4, 5, 6])

# A target fully OUTSIDE the disputed region still works precisely even
# though the flow contains a conflict elsewhere (no blanket stream masking).
# Dispute covers [0,14); offsets 16..20 are only ever seen once.
out2 = os.path.join(SCRATCH, "scenario_d_out2.pcap")
rep2 = redact_pcap(src, out2,
                   [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 16, 19)])
pk2 = [Ether(d) for d, _ in read_raw(out2)]
check("7: conflict elsewhere does not widen unrelated range",
      set(rep2.masked_frames) == {6}
      and bytes(pk2[5][TCP].payload) == b"-W***D",
      detail=repr(bytes(pk2[5][TCP].payload)))


# ---------------------------------------------------------------------------
# Scenario E: multiple ranges in one frame, adjacent + overlapping merge
# ---------------------------------------------------------------------------
section("Scenario E: several ranges hitting one frame")
b = FlowBuilder()
stream = b"abcdefghijklmnop"
b.cdata(0, stream)                             # frame 4, all 16 bytes
src = b.write("scenario_e.pcap")
out = os.path.join(SCRATCH, "scenario_e_out.pcap")
rep = redact_pcap(src, out, [
    MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 1, 4),
    MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 3, 7),   # overlaps first
    MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 10, 12),
])
pk = [Ether(d) for d, _ in read_raw(out)]
check("E: merged ranges [1,7)+[10,12)",
      bytes(pk[3][TCP].payload) == b"a******hij**mnop",
      detail=repr(bytes(pk[3][TCP].payload)))
pstart, _, _ = tcp_payload_bounds(read_raw(out)[3][0])
expected_abs = [[pstart + 1, pstart + 7], [pstart + 10, pstart + 12]]
check("E: report contains merged ranges",
      [list(r) for r in rep.masked_frames[4]] == expected_abs,
      detail=str(rep.masked_frames[4]))


# ---------------------------------------------------------------------------
# Scenario F: sequence-number wraparound
# ---------------------------------------------------------------------------
section("Scenario F: 32-bit sequence wrap")
b = FlowBuilder(c2s=("10.0.0.1", 4000, "10.0.0.2", 80, 0xFFFFFFF8),
                s2c=("10.0.0.2", 80, "10.0.0.1", 4000, 7))
# ISN 0xFFFFFFF8 -> first data seq 0xFFFFFFF9; offsets:
#   [0,7) use seqs FFFFF.. wrapping to 4 ; stream 10 bytes
stream = b"WRAPTEST!!"
b.cdata(0, stream[0:8])                        # seqs FFFFFF F9..(wrap)
b.cdata(8, stream[8:])                         # frame 5
src = b.write("scenario_f.pcap")
out = os.path.join(SCRATCH, "scenario_f_out.pcap")
rep = redact_pcap(src, out,
                  [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 2, 9)])
pk = [Ether(d) for d, _ in read_raw(out)]
check("F: wrap frame4", bytes(pk[3][TCP].payload) == b"WR******",
      detail=repr(bytes(pk[3][TCP].payload)))
check("F: wrap frame5", bytes(pk[4][TCP].payload) == b"*!",
      detail=repr(bytes(pk[4][TCP].payload)))
check("F: both frames reported", set(rep.masked_frames) == {4, 5})


# ---------------------------------------------------------------------------
# Scenario G: two independent connections in one file, only one touched
# ---------------------------------------------------------------------------
section("Scenario G: connection isolation")
b1 = FlowBuilder(c2s=("10.0.1.1", 5000, "10.0.1.2", 80, 11),
                 s2c=("10.0.1.2", 80, "10.0.1.1", 5000, 22))
b1.cdata(0, b"CONN1-SECRET-xx")               # frame 4
b2 = FlowBuilder(c2s=("10.0.2.1", 6000, "10.0.2.2", 80, 33),
                 s2c=("10.0.2.2", 80, "10.0.2.1", 6000, 44))
b2.cdata(0, b"CONN2-KEEPME-yy")               # frame 8 (3 handshake + data)
mixed = b1.frames + b2.frames
src = os.path.join(SCRATCH, "scenario_g.pcap")
wrpcap(src, mixed)
out = os.path.join(SCRATCH, "scenario_g_out.pcap")
rep = redact_pcap(src, out,
                  [MaskRange("10.0.1.1", 5000, "10.0.1.2", 80, 6, 12)])
before_g = read_raw(src)
after_g = read_raw(out)
check("G: only frame 4 changed",
      diff_positions(before_g[3][0], after_g[3][0])
      and all(diff_positions(before_g[i][0], after_g[i][0]) == []
              for i in range(len(before_g)) if i != 3))
pk = [Ether(d) for d, _ in after_g]
check("G: conn1 masked",
      bytes(pk[3][TCP].payload) == b"CONN1-******-xx")
check("G: conn2 untouched",
      bytes(pk[7][TCP].payload) == b"CONN2-KEEPME-yy")


# ---------------------------------------------------------------------------
# Scenario H: malformed / unsupported inputs are rejected, no output written
# ---------------------------------------------------------------------------
section("Scenario H: input validation")
out = os.path.join(SCRATCH, "scenario_h_out.pcap")

# H1: fragmented IP
frag = (Ether() / IP(src="10.0.0.1", dst="10.0.0.2", flags="MF")
        / TCP(sport=1, dport=2, seq=1, flags="S"))
src = os.path.join(SCRATCH, "h_frag.pcap")
wrpcap(src, frag)
try:
    redact_pcap(src, out, [MaskRange("10.0.0.1", 1, "10.0.0.2", 2, 0, 1)])
    check("H1: fragment rejected", False)
except SanitizationError as ex:
    check("H1: fragment rejected", True, detail=str(ex)[:50])
check("H1: no output", not os.path.exists(out))

# H2: data without SYN
no_syn = (Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
          / TCP(sport=1, dport=2, seq=100, flags="PA") / Raw(b"abc"))
src = os.path.join(SCRATCH, "h_nosyn.pcap")
wrpcap(src, no_syn)
try:
    redact_pcap(src, out, [MaskRange("10.0.0.1", 1, "10.0.0.2", 2, 0, 2)])
    check("H2: missing SYN rejected", False)
except SanitizationError as ex:
    check("H2: missing SYN rejected", True, detail=str(ex)[:50])

# H3: truncated frame (caplen shorter than IP total length)
full = bytes(Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
             / TCP(sport=1, dport=2, seq=1, flags="S") / Raw(b"x" * 20))
src = os.path.join(SCRATCH, "h_trunc.pcap")
with RawPcapWriter(src, linktype=1) as w:
    w.write_header(None)
    w.write_packet(full[:-8], caplen=len(full) - 8, wirelen=len(full))
try:
    redact_pcap(src, out, [MaskRange("10.0.0.1", 1, "10.0.0.2", 2, 0, 1)])
    check("H3: truncated frame rejected", False)
except SanitizationError as ex:
    check("H3: truncated frame rejected", True, detail=str(ex)[:50])

# H4: repeated SYN on same four-tuple
b = FlowBuilder()
b._frame("10.0.0.1", 4000, "10.0.0.2", 80, 999, flags="S")
src = b.write("h_resyn.pcap")
try:
    redact_pcap(src, out, [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 0, 1)])
    check("H4: reused four-tuple rejected", False)
except SanitizationError as ex:
    check("H4: reused four-tuple rejected", True, detail=str(ex)[:50])

# H5: unknown direction
b = FlowBuilder()
src = b.write("h_baddir.pcap")
try:
    redact_pcap(src, out,
                [MaskRange("10.9.9.9", 4000, "10.0.0.2", 80, 0, 1)])
    check("H5: unknown direction rejected", False)
except SanitizationError as ex:
    check("H5: unknown direction rejected", True, detail=str(ex)[:50])


# ---------------------------------------------------------------------------
# Scenario I: raw-record fidelity — untouched output bytes are identical
# and the file re-parses through TCPSession with intact framing (req 6)
# ---------------------------------------------------------------------------
section("Scenario I: writer fidelity (same original frames, no repacketization)")
b = FlowBuilder()
stream = b"abcdefghij"
b.cdata(0, stream)                              # frame 4
src = b.write("scenario_i.pcap")
out = os.path.join(SCRATCH, "scenario_i_out.pcap")
redact_pcap(src, out,
            [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 2, 6)])
ri, ro = read_raw(src), read_raw(out)
check("I: same record count and metadata",
      len(ri) == len(ro) and all(a[1] == b[1] for a, b in zip(ri, ro)))
# Packet counts/lengths identical; segmentation untouched.
check("I: identical frame lengths",
      all(len(a[0]) == len(b[0]) for a, b in zip(ri, ro)))
# Masked frame still dissects as one Ethernet/IP/TCP frame with one Raw layer.
p = Ether(ro[3][0])
check("I: still one Raw layer, same payload length",
      Raw in p and len(bytes(p[TCP].payload)) == 10
      and Padding not in p)
check("I: masked payload", bytes(p[TCP].payload) == b"ab****ghij")
# Req 3 again on this file, plus checksum field position stability.
pstart, pend, pkt = tcp_payload_bounds(ro[3][0])
tcp_start = 14 + pkt[IP].ihl * 4
check("I: output checksum valid",
      in4_chksum(6, pkt[IP], ro[3][0][tcp_start:pend]) == 0)


# ---------------------------------------------------------------------------
# Scenario J: conflicting retransmit arriving AFTER reassembler consumption.
# TCPSession's own diagnostics cannot see this; the frame index must.
# ---------------------------------------------------------------------------
section("Scenario J: post-consumption conflicting retransmit")
frames = []
def jframe(seq, pay=b"", flags="PA"):
    p = (Ether() / IP(src="1.1.1.1", dst="2.2.2.2")
         / TCP(sport=9, dport=10, seq=seq, flags=flags))
    if pay:
        p = p / Raw(pay)
    frames.append(p)
jframe(100, flags="S")
jframe(101, b"HELLO-ORIG")     # frame 2, original bytes, consumed first
jframe(101, b"HELLO-INJE")     # frame 3, late different-value copy
src = os.path.join(SCRATCH, "scenario_j.pcap")
wrpcap(src, frames)
out = os.path.join(SCRATCH, "scenario_j_out.pcap")
try:
    redact_pcap(src, out,
                [MaskRange("1.1.1.1", 9, "2.2.2.2", 10, 7, 9)])
    check("J: refuse on late conflict", False)
except SanitizationError as ex:
    check("J: refuse on late conflict", "frames 2 vs 3" in str(ex),
          detail=str(ex)[:80])
rep = redact_pcap(
    src, out,
    [MaskRange("1.1.1.1", 9, "2.2.2.2", 10, 7, 9,
               on_uncertainty="expand")])
check("J: dispute evidence names both frames",
      rep.disputes == [("1.1.1.1:9 -> 2.2.2.2:10", 6, 10, 2, 3)],
      detail=str(rep.disputes))
pk = [Ether(d) for d, _ in read_raw(out)]
check("J: both competing copies fully masked",
      bytes(pk[1][TCP].payload) == b"*" * 10
      and bytes(pk[2][TCP].payload) == b"*" * 10)
joined = b"".join(d for d, _ in read_raw(out))
check("J: neither value leaks", b"ORIG" not in joined and b"INJE" not in joined)


# ---------------------------------------------------------------------------
# Scenario K: TCP/IP options shift payload offsets; masking must still land
# on payload bytes and recompute over the correct segment bounds.
# ---------------------------------------------------------------------------
section("Scenario K: TCP + IP options offset handling")
frames = []
def kframe(seq, pay=b"", flags="PA"):
    p = (
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2",
             options=[IPOption_RR(copy_flag=1)])
        / TCP(sport=4000, dport=80, seq=seq, flags=flags,
              options=[("NOP", None), ("MSS", 1460)])
    )
    if pay:
        p = p / Raw(pay)
    frames.append(p)
kframe(100, flags="S")
kframe(101, b"OPTION-PAYLOAD-12345")      # frame 2, 20 payload bytes
src = os.path.join(SCRATCH, "scenario_k.pcap")
wrpcap(src, frames)
before_k = read_raw(src)
pstart_k, pend_k, pkt_k = tcp_payload_bounds(before_k[1][0])
check("K: options really shift the payload",
      pkt_k[IP].ihl > 5 and pkt_k[TCP].dataofs > 5
      and pstart_k > 54, detail="ihl=%d dataofs=%d pstart=%d"
      % (pkt_k[IP].ihl, pkt_k[TCP].dataofs, pstart_k))
out = os.path.join(SCRATCH, "scenario_k_out.pcap")
rep = redact_pcap(src, out,
                  [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 7, 14)])
after_k = read_raw(out)
pk = Ether(after_k[1][0])
check("K: payload masked at correct offset",
      bytes(pk[TCP].payload) == b"OPTION-*******-12345",
      detail=repr(bytes(pk[TCP].payload)))
# Every changed byte is either in the payload or the checksum field.
diffs = set(diff_positions(before_k[1][0], after_k[1][0]))
cpos = 14 + pkt_k[IP].ihl * 4 + 16
check("K: only payload + checksum changed despite options",
      diffs <= (set(range(pstart_k, pend_k)) | {cpos, cpos + 1}),
      detail=str(sorted(diffs)[:6]))
tcp_start = 14 + pkt_k[IP].ihl * 4
check("K: checksum valid over option-shifted segment",
      in4_chksum(6, pk[IP], after_k[1][0][tcp_start:pend_k]) == 0)
check("K: reported ranges are frame-absolute",
      rep.masked_frames[2] == [(pstart_k + 7, pstart_k + 14)],
      detail=str(rep.masked_frames))


# ---------------------------------------------------------------------------
# Scenario L: identical retransmits are not disputes; refusal leaves any
# pre-existing output path untouched.
# ---------------------------------------------------------------------------
section("Scenario L: same-value overlaps and no-output-on-refusal")
b = FlowBuilder()
b.cdata(0, b"abcdefghij")                 # frame 4 [0,10)
b.cdata(0, b"abcdefghij")                 # frame 5 identical retransmit
src = b.write("scenario_l.pcap")
out = os.path.join(SCRATCH, "scenario_l_out.pcap")
rep = redact_pcap(src, out,
                  [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 2, 6)])
check("L: identical retransmit is not a dispute", rep.disputes == [])
check("L: both identical copies masked",
      sorted(rep.masked_frames) == [4, 5])
pk = [Ether(d) for d, _ in read_raw(out)]
check("L: both payloads precise",
      bytes(pk[3][TCP].payload) == b"ab****ghij"
      and bytes(pk[4][TCP].payload) == b"ab****ghij")

b = FlowBuilder()
b.cdata(0, b"abcdefghij")
b.cdata(3, b"defgh")                      # identical subset overlap [3,8)
src = b.write("scenario_l2.pcap")
out = os.path.join(SCRATCH, "scenario_l2_out.pcap")
rep = redact_pcap(src, out,
                  [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 2, 7)])
check("L: identical partial overlap is not a dispute", rep.disputes == [])
pk = [Ether(d) for d, _ in read_raw(out)]
check("L: subset overlap masking",
      bytes(pk[3][TCP].payload) == b"ab*****hij"
      and bytes(pk[4][TCP].payload) == b"****h")

b = FlowBuilder()
b.cdata(0, b"abcd")
b.cdata(8, b"ijkl")                       # gap [4,8)
src = b.write("scenario_l3.pcap")
stale = os.path.join(SCRATCH, "stale_out.pcap")
with open(stale, "wb") as fh:
    fh.write(b"STALE-CONTENT")
try:
    redact_pcap(src, stale,
                [MaskRange("10.0.0.1", 4000, "10.0.0.2", 80, 2, 9)])
    check("L: gap refusal raised", False)
except SanitizationError:
    check("L: gap refusal raised", True)
with open(stale, "rb") as fh:
    check("L: pre-existing output path untouched on refusal",
          fh.read() == b"STALE-CONTENT")


# ---------------------------------------------------------------------------
# Scenario M: pcap container fidelity (byte order, nano precision, headers)
# ---------------------------------------------------------------------------
section("Scenario M: pcap global/record header fidelity")
frames = []
def mframe(seq, pay=b"", flags="PA"):
    p = (Ether() / IP(src="1.1.1.1", dst="2.2.2.2")
         / TCP(sport=9, dport=10, seq=seq, flags=flags))
    if pay:
        p = p / Raw(pay)
    frames.append(p)
mframe(100, flags="S")
mframe(101, b"abcdefghij")
src = os.path.join(SCRATCH, "scenario_m.pcap")
with RawPcapWriter(src, linktype=1, endianness=">", nano=True) as w:
    w.write_header(None)
    for i, p in enumerate(frames):
        raw_p = bytes(p)
        w.write_packet(raw_p, sec=2000 + i, usec=456,
                       caplen=len(raw_p), wirelen=len(raw_p))
with RawPcapReader(src) as r:
    check("M: input is big-endian nano", r.endian == ">" and r.nano)
out = os.path.join(SCRATCH, "scenario_m_out.pcap")
redact_pcap(src, out,
            [MaskRange("1.1.1.1", 9, "2.2.2.2", 10, 2, 6)])
with RawPcapReader(out) as r:
    check("M: output keeps big-endian nano", r.endian == ">" and r.nano)
check("M: 24-byte global header byte-identical",
      open(src, "rb").read(24) == open(out, "rb").read(24))
in_recs, out_recs = read_raw(src), read_raw(out)
check("M: record headers (timestamp/len) preserved",
      [m for _, m in in_recs] == [m for _, m in out_recs])
check("M: SYN frame fully identical", in_recs[0][0] == out_recs[0][0])

shutil.rmtree(SCRATCH, ignore_errors=True)
print("\n========================================")
print("RESULT: %d passed, %d failed" % (PASS, FAIL))
print("scratch directory removed: %s" % SCRATCH)
sys.exit(1 if FAIL else 0)
