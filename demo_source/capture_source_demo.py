#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Capture-source isolation demo for the offline PCAPNG/TCPSession chain.

Runs fully offline: every capture file is generated locally with the small
block writer in :mod:`pcapng_fixture`, then read back through Scapy's normal
``sniff(offline=..., session=TCPSession(ambiguity="report"))`` entry point.

The same HTTP request is split into two complementary TCP halves that land on
two distinct collection points (two interfaces of one section, two sections,
or two files) sharing the same interface name, IP addresses, ports and TCP
sequence numbers.  Before the fix Scapy reassembled both halves into one HTTP
message even though no single collection point ever saw the whole request;
after the fix each collection point keeps its own flow and only emits a
diagnostic for the bytes it is actually missing.
"""

import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scapy.all  # noqa: F401  register dissector bindings
from scapy.layers.http import HTTPRequest
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.sendrecv import sniff
from scapy.sessions import TCPSession
from scapy.utils import PcapNgReader

from pcapng_fixture import PcapNgFixture

SRC, DST = "10.0.0.1", "10.0.0.2"
SPORT, DPORT = 5555, 80
ISN = 1000
IFNAME = "mon0"

REQUEST = (
    b"POST /split HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"Content-Length: 4\r\n\r\nbody"
)
# Cut just after the end of the HTTP headers, so each collection point can
# parse the Content-Length and detect that part of the declared message is
# absent from its own capture.
HEADER_END = REQUEST.index(b"\r\n\r\n") + 4


def _tcp(flags, seq, payload=b""):
    packet = (
        Ether()
        / IP(src=SRC, dst=DST)
        / TCP(sport=SPORT, dport=DPORT, seq=seq, flags=flags)
    )
    if payload:
        packet = packet / Raw(load=payload)
    return packet


def split_packets():
    """SYN, header half, body half and two FIN markers.

    The two complementary ranges together cover the whole request, but each
    collection point only ever receives one of them.
    """
    cut = HEADER_END
    syn = _tcp("S", ISN)
    first = _tcp("PA", ISN + 1, REQUEST[:cut])
    second = _tcp("PA", ISN + 1 + cut, REQUEST[cut:])
    # A FIN at the full stream length marks the expected end of each
    # direction, so finish() can report the half each capture point misses.
    fin_after_first = _tcp("FA", ISN + 1 + cut)
    fin_after_second = _tcp("FA", ISN + 1 + len(REQUEST))
    return syn, first, second, fin_after_first, fin_after_second, cut


def _read_sources(path):
    sources = []
    with PcapNgReader(path) as reader:
        for packet in reader:
            sources.append(packet.capture_source)
    return sources


def run_session(paths):
    session = TCPSession(ambiguity="report")
    decoded = sniff(offline=paths, session=session)
    open_diags = session.finish()
    return decoded, session, open_diags


def _count_http(packets):
    return sum(1 for packet in packets if HTTPRequest in packet)


def banner(title):
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def main():
    workdir = tempfile.mkdtemp(prefix="capture-source-demo-")
    syn, first, second, fin_first, fin_second, cut = split_packets()

    # ------------------------------------------------------------------
    # Scenario 0: the same capture, with and without source identity
    # ------------------------------------------------------------------
    banner("0. Before/after contrast on the two-interface capture")
    contrast = os.path.join(workdir, "contrast.pcapng")
    fx = PcapNgFixture()
    if0 = fx.add_interface(IFNAME)
    if1 = fx.add_interface(IFNAME)
    fx.add_packet(if0, 1_000_000, syn)
    fx.add_packet(if0, 2_000_000, first)
    fx.add_packet(if0, 2_500_000, fin_first)
    fx.add_packet(if1, 3_000_000, second)
    fx.add_packet(if1, 3_500_000, fin_second)
    fx.write(contrast)
    # "Before": erase the capture points so every packet collapses onto one
    # TCP identity, the historical behavior that merged both halves.
    legacy_packets = scapy.all.rdpcap(contrast)
    for packet in legacy_packets:
        packet.capture_source = None
    legacy = sniff(
        offline=legacy_packets,
        session=TCPSession(ambiguity="report"),
    )
    fixed_decoded, fixed_session, _ = run_session(contrast)
    print("  without source identity (old behavior): %d HTTP message "
          "stitched together" % _count_http(legacy))
    print("  with capture sources      (new behavior): %d HTTP messages; "
          "%d isolated flows" % (
              _count_http(fixed_decoded),
              len(fixed_session._ambiguous_flows),
          ))

    # ------------------------------------------------------------------
    # Scenario 1: two interfaces in one section, same name/5-tuple/seqs
    # ------------------------------------------------------------------
    banner("1. Two interfaces in one PCAPNG section (identical ifname)")
    one_section = os.path.join(workdir, "two_interfaces.pcapng")
    fx = PcapNgFixture()
    if0 = fx.add_interface(IFNAME)
    if1 = fx.add_interface(IFNAME)
    fx.add_packet(if0, 1_000_000, syn)
    fx.add_packet(if0, 2_000_000, first)
    fx.add_packet(if0, 2_500_000, fin_first)
    fx.add_packet(if1, 3_000_000, second)
    fx.add_packet(if1, 3_500_000, fin_second)
    fx.write(one_section)

    for source in _read_sources(one_section):
        print("  frame source: %s" % source.summary())
    decoded, session, open_diags = run_session(one_section)
    merged = [p for p in decoded if HTTPRequest in p]
    print("  reassembled HTTP messages: %d (expected 0)" % len(merged))
    for diag in open_diags:
        print("  diagnostic: %s" % diag.summary())
    flow_sources = {
        flow.source for flow in session._ambiguous_flows.values()
    }
    print("  distinct flow capture points: %d (expected 2)"
          % len(flow_sources))

    # ------------------------------------------------------------------
    # Scenario 2: two sections, interface IDs restart at zero
    # ------------------------------------------------------------------
    banner("2. Two sections in one file, interface IDs restart at zero")
    two_sections = os.path.join(workdir, "two_sections.pcapng")
    fx = PcapNgFixture()
    # Section 0: its own SYN plus the first half of the request.
    sid0 = fx.add_interface(IFNAME)
    fx.add_packet(sid0, 1_000_000, syn)
    fx.add_packet(sid0, 2_000_000, first)
    fx.add_packet(sid0, 2_500_000, fin_first)
    # Section 1: interface IDs restart; a fresh SYN starts an independent
    # flow even though the 5-tuple, ISN and interface ID are identical.
    fx.new_section()
    sid1 = fx.add_interface(IFNAME)  # same ID 0, new section
    fx.add_packet(sid1, 3_000_000, syn)
    fx.add_packet(sid1, 4_000_000, second)
    fx.add_packet(sid1, 4_500_000, fin_second)
    fx.write(two_sections)

    seen = _read_sources(two_sections)
    print("  section numbers seen: %s" % sorted({s.section for s in seen}))
    decoded, session, open_diags = run_session(two_sections)
    merged = [p for p in decoded if HTTPRequest in p]
    print("  reassembled HTTP messages: %d (expected 0)" % len(merged))
    section_numbers = {
        flow.source.section for flow in session._ambiguous_flows.values()
    }
    print("  flows grouped by section: %s (expected {0, 1})"
          % section_numbers)
    print("  diagnostics: %d" % len(open_diags))
    for diag in open_diags:
        print("    %s" % diag.summary())
    assert section_numbers == {0, 1}

    # ------------------------------------------------------------------
    # Scenario 3: two separate files, same section/interface numbers
    # ------------------------------------------------------------------
    banner("3. sniff(offline=[file_a, file_b]) with colliding numbers")
    file_a = os.path.join(workdir, "capture_a.pcapng")
    file_b = os.path.join(workdir, "capture_b.pcapng")
    # Each file contains its own SYN, so the missing half appears as a gap
    # diagnostic attributed to that file rather than being silently merged.
    for path, data_packet, fin_packet in (
        (file_a, first, fin_first),
        (file_b, second, fin_second),
    ):
        fx = PcapNgFixture()
        only_if = fx.add_interface(IFNAME)
        fx.add_packet(only_if, 1_000_000, syn)
        fx.add_packet(only_if, 2_000_000, data_packet)
        fx.add_packet(only_if, 3_000_000, fin_packet)
        fx.write(path)

    decoded, session, open_diags = run_session([file_a, file_b])
    merged = [p for p in decoded if HTTPRequest in p]
    print("  reassembled HTTP messages: %d (expected 0)" % len(merged))
    file_names = {
        flow.source.filename for flow in session._ambiguous_flows.values()
    }
    print("  distinct source files: %d (expected 2)" % len(file_names))
    assert file_names == {file_a, file_b}
    diag_files = {d.capture_source.filename for d in open_diags}
    print("  diagnostics attributed to files: %d" % len(diag_files))
    for diag in open_diags:
        print("  diagnostic: %s" % diag.summary())
    assert diag_files == {file_a, file_b}

    # ------------------------------------------------------------------
    # Scenario 4: delivered message + diagnostics stay traceable on close
    # ------------------------------------------------------------------
    banner("4. Origin survives reader close and is attached to outputs")
    complete = os.path.join(workdir, "complete.pcapng")
    full_request = _tcp("PA", ISN + 1, REQUEST)
    fx = PcapNgFixture()
    only_if = fx.add_interface(IFNAME)
    fx.add_packet(only_if, 1_000_000, syn)
    fx.add_packet(only_if, 2_000_000, full_request)
    fx.write(complete)

    decoded, session, _ = run_session(complete)
    message = next(p for p in decoded if HTTPRequest in p)
    origin = message.capture_source
    print("  delivered message: %r body=%r" % (
        message[HTTPRequest].Path,
        bytes(message[HTTPRequest].payload),
    ))
    print("  message capture_source: %s" % origin.summary())
    # The reader (and its file descriptor) is gone at this point; the
    # CaptureSource is a standalone object copied onto the packet.
    with PcapNgReader(complete) as reader:
        pass
    assert reader.f.closed
    print("  reader closed; packet still traceable: %s"
          % origin.to_dict())

    # ------------------------------------------------------------------
    # Scenario 5: single file / section / interface behaves as before
    # ------------------------------------------------------------------
    banner("5. Single file, single section, single interface (no regression)")
    decoded, session, open_diags = run_session(complete)
    messages = [p for p in decoded if HTTPRequest in p]
    assert len(messages) == 1
    assert messages[0][HTTPRequest].Path == b"/split"
    assert bytes(messages[0][HTTPRequest].payload) == b"body"
    print("  one complete HTTP message delivered, no diagnostics: %s"
          % (not open_diags))

    print("\nAll scenarios finished.  Fixtures kept in %s" % workdir)
    return workdir


if __name__ == "__main__":
    main()
