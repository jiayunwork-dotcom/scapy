#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline TCP ambiguity='report' example.

This script builds a small PCAP entirely in memory, writes it to a temporary
file, and reads it through Scapy's normal ``sniff(offline=..., session=...)``
entry point.  No packets are sent and no network interface is opened.

Run with the repository checked out::

    PYTHONPATH=. python3 examples/tcp_ambiguity_report.py
"""

import os
import tempfile

from scapy.layers.http import HTTPRequest, HTTPResponse
from scapy.packet import Raw
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.sendrecv import sniff
from scapy.utils import wrpcap
from scapy.sessions import TCPSession


def http_request(path, body):
    # type: (str, bytes) -> bytes
    return (
        b"POST " + path.encode("ascii") + b" HTTP/1.1\r\n"
        b"Host: example.test\r\n"
        b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
        b"\r\n" + body
    )


def http_response(body):
    # type: (bytes) -> bytes
    return (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Length: " + str(len(body)).encode("ascii") + b"\r\n"
        b"\r\n" + body
    )


def layout_messages(messages):
    # type: (...) -> tuple
    """Return (layout, concatenated_stream); layout records [start, end)."""
    layout = []
    stream = b""
    for label, kind, body, data in messages:
        start = len(stream)
        stream += data
        end = len(stream)
        layout.append(
            {
                "label": label,
                "kind": kind,
                "body": body,
                "data": data,
                "start": start,
                "end": end,
            }
        )
    return layout, stream


def header_end(data):
    # type: (bytes) -> int
    return data.index(b"\r\n\r\n") + 4


class ExamplePcap(object):
    def __init__(self):
        self.packets = []
        self.frame_notes = {}

    def add(self, src, sport, dst, dport, isn, start, end, stream,
            flags="PA", payload=None, eth_src="02:00:00:00:00:01",
            eth_dst="02:00:00:00:00:02", note=""):
        if payload is None:
            payload = stream[start:end]
        seq = isn + 1 + start
        packet = (
            Ether(src=eth_src, dst=eth_dst)
            / IP(src=src, dst=dst)
            / TCP(sport=sport, dport=dport, seq=seq, flags=flags)
        )
        if payload:
            packet = packet / Raw(load=payload)
        self.packets.append(packet)
        frame = len(self.packets)
        self.frame_notes[frame] = note
        return frame

    def handshake(self, client, server):
        ca, cp, cisn, cmac = client
        sa, sp, sisn, smac = server
        self.packets.append(
            Ether(src=cmac, dst=smac)
            / IP(src=ca, dst=sa)
            / TCP(sport=cp, dport=sp, seq=cisn, flags="S")
        )
        self.packets.append(
            Ether(src=smac, dst=cmac)
            / IP(src=sa, dst=ca)
            / TCP(sport=sp, dport=cp, seq=sisn, ack=cisn + 1, flags="SA")
        )
        self.packets.append(
            Ether(src=cmac, dst=smac)
            / IP(src=ca, dst=sa)
            / TCP(sport=cp, dport=sp, seq=cisn + 1, ack=sisn + 1, flags="A")
        )


def build_example():
    """Build the example PCAP and its human-authored expectation table."""
    builder = ExamplePcap()

    a_client = ("10.0.0.1", 12001, 4000, "02:00:00:00:00:11")
    a_server = ("10.0.0.2", 80, 7000, "02:00:00:00:00:12")
    b_client = ("10.0.0.3", 33001, 1000, "02:00:00:00:00:21")
    b_server = ("10.0.0.4", 8080, 9000, "02:00:00:00:00:22")
    builder.handshake(a_client, a_server)
    builder.handshake(b_client, b_server)

    # Connection A, client to server:
    a_requests = [
        ("A-C1 connected-first", "request", b"ONE",
         http_request("/a/one", b"ONE")),
        ("A-C2 connected-second", "request", b"TWO-TWO",
         http_request("/a/two", b"TWO-TWO")),
        ("A-C3 reordered-filled", "request", b"0123456789",
         http_request("/a/order", b"0123456789")),
        ("A-C4 conflict-held", "request", b"CONFLICT-DATA",
         http_request("/a/conflict", b"CONFLICT-DATA")),
        ("A-C5 after-conflict-delivered", "request", b"AFTER",
         http_request("/a/after", b"AFTER")),
        ("A-C6 trailing-gap-held", "request", b"ENDGAP-BODY",
         http_request("/a/gap", b"ENDGAP-BODY")),
    ]
    a_req_layout, a_req_stream = layout_messages(a_requests)
    ac = a_client
    asrv = a_server

    first_two_end = a_req_layout[1]["end"]
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                0, first_two_end, a_req_stream,
                eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S first two pipelined messages")

    m3 = a_req_layout[2]
    s3, e3 = m3["start"], m3["end"]
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                s3, s3 + 5, a_req_stream, eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S reordered segment 1/3")
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                s3 + 8, e3, a_req_stream, eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S reordered segment 3/3, hole [+5,+8)")
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                s3 + 5, s3 + 8, a_req_stream, eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S hole fill")
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                s3, s3 + 5, a_req_stream, eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S same-value retransmission")

    m4 = a_req_layout[3]
    m5 = a_req_layout[4]
    s4, e4 = m4["start"], m4["end"]
    conflict_start = s4 + header_end(m4["data"]) + 2
    conflict_end = conflict_start + 5
    bad = bytes(b ^ 0x01 for b in a_req_stream[conflict_start:conflict_end])
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                s4, conflict_end, a_req_stream,
                eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S original bytes covering conflict")
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                conflict_start, conflict_end, a_req_stream, payload=bad,
                eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S different overlapping retransmission")
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                conflict_end, m5["end"], a_req_stream,
                eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S finish conflict message and next message")

    m6 = a_req_layout[5]
    s6, e6 = m6["start"], m6["end"]
    body6 = s6 + header_end(m6["data"])
    gap_start = body6 + 2
    gap_end = body6 + 7
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                s6, gap_start, a_req_stream, eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S final message prefix")
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                gap_end, e6, a_req_stream, eth_src=ac[3], eth_dst=asrv[3],
                note="A C->S final tail, body gap left unresolved")

    # Connection A, server to client: one good response and one gapped response.
    a_responses = [
        ("A-S1 delivered", "response", b"RESP-ONE", http_response(b"RESP-ONE")),
        ("A-S2 gap-held", "response", b"RESP-GAP-BODY",
         http_response(b"RESP-GAP-BODY")),
    ]
    a_resp_layout, a_resp_stream = layout_messages(a_responses)
    r2 = a_resp_layout[1]
    r2_body = r2["start"] + header_end(r2["data"])
    rg_start = r2_body + 2
    rg_end = r2_body + 7
    builder.add(asrv[0], asrv[1], ac[0], ac[1], asrv[2],
                0, rg_start, a_resp_stream,
                eth_src=asrv[3], eth_dst=ac[3],
                note="A S->C response one and response-two prefix")
    builder.add(asrv[0], asrv[1], ac[0], ac[1], asrv[2],
                rg_end, r2["end"], a_resp_stream,
                eth_src=asrv[3], eth_dst=ac[3],
                note="A S->C tail with unresolved body gap")

    # Connection B, client to server: separate conflict from connection A.
    b_requests = [
        ("B-C1 delivered", "request", b"B-ONE", http_request("/b/one", b"B-ONE")),
        ("B-C2 conflict-held", "request", b"B-CONFLICT-BODY",
         http_request("/b/conflict", b"B-CONFLICT-BODY")),
    ]
    b_req_layout, b_req_stream = layout_messages(b_requests)
    bc, bs = b_client, b_server
    builder.add(bc[0], bc[1], bs[0], bs[1], bc[2],
                0, b_req_layout[0]["end"], b_req_stream,
                eth_src=bc[3], eth_dst=bs[3], note="B C->S first message")
    b2 = b_req_layout[1]
    bcs = b2["start"] + header_end(b2["data"]) + 1
    bce = bcs + 4
    bbad = bytes((b + 7) % 256 for b in b_req_stream[bcs:bce])
    builder.add(bc[0], bc[1], bs[0], bs[1], bc[2],
                b2["start"], bce, b_req_stream,
                eth_src=bc[3], eth_dst=bs[3],
                note="B C->S original conflict bytes")
    builder.add(bc[0], bc[1], bs[0], bs[1], bc[2],
                bcs, bce, b_req_stream, payload=bbad,
                eth_src=bc[3], eth_dst=bs[3],
                note="B C->S different overlap")
    builder.add(bc[0], bc[1], bs[0], bs[1], bc[2],
                bce, b2["end"], b_req_stream,
                eth_src=bc[3], eth_dst=bs[3],
                note="B C->S complete disputed message")

    # Connection B, server to client: separate unresolved gap.
    b_responses = [
        ("B-S1 delivered", "response", b"B-RESP-OK",
         http_response(b"B-RESP-OK")),
        ("B-S2 gap-held", "response", b"B-SERVER-GAP",
         http_response(b"B-SERVER-GAP")),
    ]
    b_resp_layout, b_resp_stream = layout_messages(b_responses)
    bs2 = b_resp_layout[1]
    bs_body = bs2["start"] + header_end(bs2["data"])
    bsg_start = bs_body + 1
    bsg_end = bs_body + 6
    builder.add(bs[0], bs[1], bc[0], bc[1], bs[2],
                0, bsg_start, b_resp_stream,
                eth_src=bs[3], eth_dst=bc[3], note="B S->C prefix")
    builder.add(bs[0], bs[1], bc[0], bc[1], bs[2],
                bsg_end, bs2["end"], b_resp_stream,
                eth_src=bs[3], eth_dst=bc[3], note="B S->C gapped tail")

    # Explicit end flags must not make missing ranges look complete.
    builder.add(ac[0], ac[1], asrv[0], asrv[1], ac[2],
                a_req_layout[-1]["end"], a_req_layout[-1]["end"],
                a_req_stream, payload=b"", flags="FA",
                eth_src=ac[3], eth_dst=asrv[3], note="A C->S FIN")
    builder.add(asrv[0], asrv[1], ac[0], ac[1], asrv[2],
                a_resp_layout[-1]["end"], a_resp_layout[-1]["end"],
                a_resp_stream, payload=b"", flags="FA",
                eth_src=asrv[3], eth_dst=ac[3], note="A S->C FIN")
    builder.add(bc[0], bc[1], bs[0], bs[1], bc[2],
                b_req_layout[-1]["end"], b_req_layout[-1]["end"],
                b_req_stream, payload=b"", flags="R",
                eth_src=bc[3], eth_dst=bs[3], note="B C->S RST")
    builder.add(bs[0], bs[1], bc[0], bc[1], bs[2],
                b_resp_layout[-1]["end"], b_resp_layout[-1]["end"],
                b_resp_stream, payload=b"", flags="R",
                eth_src=bs[3], eth_dst=bc[3], note="B S->C RST")

    expected = {
        "layouts": {
            "10.0.0.1:12001 -> 10.0.0.2:80": (ac[2], a_req_layout),
            "10.0.0.2:80 -> 10.0.0.1:12001": (asrv[2], a_resp_layout),
            "10.0.0.3:33001 -> 10.0.0.4:8080": (bc[2], b_req_layout),
            "10.0.0.4:8080 -> 10.0.0.3:33001": (bs[2], b_resp_layout),
        },
        "delivered": {
            "10.0.0.1:12001 -> 10.0.0.2:80": [
                (b"/a/one", b"ONE"),
                (b"/a/two", b"TWO-TWO"),
                (b"/a/order", b"0123456789"),
                (b"/a/after", b"AFTER"),
            ],
            "10.0.0.2:80 -> 10.0.0.1:12001": [
                (200, b"RESP-ONE"),
            ],
            "10.0.0.3:33001 -> 10.0.0.4:8080": [
                (b"/b/one", b"B-ONE"),
            ],
            "10.0.0.4:8080 -> 10.0.0.3:33001": [
                (200, b"B-RESP-OK"),
            ],
        },
    }
    return builder.packets, expected


def message_identity(packet):
    if HTTPRequest in packet:
        layer = packet[HTTPRequest]
        body = bytes(layer.payload)
        return "%s %s" % (layer.Method.decode(), layer.Path.decode()), body
    if HTTPResponse in packet:
        layer = packet[HTTPResponse]
        body = bytes(layer.payload)
        return "HTTP %s" % layer.Status_Code.decode(), body
    return packet.summary(), b""


def direction_key(packet):
    tcp = packet[TCP]
    ip = packet[IP]
    return "%s:%s -> %s:%s" % (ip.src, tcp.sport, ip.dst, tcp.dport)


def run(pcap_path=None):
    packets, expected = build_example()
    if pcap_path is None:
        descriptor, pcap_path = tempfile.mkstemp(
            prefix="tcp-ambiguity-", suffix=".pcap"
        )
        os.close(descriptor)
    wrpcap(pcap_path, packets)

    session = TCPSession(ambiguity="report")
    decoded = sniff(offline=pcap_path, session=session)
    session.finish()
    return pcap_path, expected, decoded, session


def main():
    pcap_path, expected, decoded, session = run()
    diagnostics = session.diagnostics
    open_diagnostics = session.finish()

    print("Offline PCAP: %s" % pcap_path)
    print("\nHuman-authored HTTP messages and sequence intervals:")
    for direction, (isn, layout) in expected["layouts"].items():
        print("  " + direction + " (ISN %d)" % isn)
        for item in layout:
            print(
                "    %-34s body=%-18r app=[%3d,%3d) "
                "rel-seq=[%3d,%3d) raw-seq=[%5d,%5d)"
                % (
                    item["label"],
                    item["body"],
                    item["start"],
                    item["end"],
                    item["start"] + 1,
                    item["end"] + 1,
                    isn + 1 + item["start"],
                    isn + 1 + item["end"],
                )
            )

    print("\nDelivered definite HTTP messages: %d" % len(decoded))
    for packet in decoded:
        identity, body = message_identity(packet)
        print("  %-42s body=%r" % (direction_key(packet) + " " + identity, body))

    print("\nDiagnostics available from session.diagnostics:")
    for diagnostic in diagnostics:
        print("  " + diagnostic.summary())
    print("\nfinish() returned %d open diagnostics." % len(open_diagnostics))


if __name__ == "__main__":
    main()
