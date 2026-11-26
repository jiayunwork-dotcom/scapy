import sys
sys.path.insert(0, "/workspace")
sys.path.insert(0, "/workspace/demo_source")

import scapy.all  # noqa: F401  register layer bindings
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from pcapng_fixture import PcapNgFixture

# One HTTP request split in two complementary halves, identical 5-tuple/seq,
# captured by two different interfaces (same ifname) of the same section.
REQ = (
    b"POST /split HTTP/1.1\r\n"
    b"Host: example.test\r\n"
    b"Content-Length: 4\r\n\r\nbody"
)
half = len(REQ) // 2

ISN = 1000
packets = []
# SYN on iface 0
packets.append(
    Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
    / TCP(sport=5555, dport=80, seq=ISN, flags="S")
)
# first half -> iface 0
packets.append(
    Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
    / TCP(sport=5555, dport=80, seq=ISN + 1, flags="PA")
    / Raw(load=REQ[:half])
)
# second half -> iface 1 (complementary sequence range)
packets.append(
    Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
    / TCP(sport=5555, dport=80, seq=ISN + 1 + half, flags="PA")
    / Raw(load=REQ[half:])
)

fx = PcapNgFixture()
if0 = fx.add_interface("mon0")
if1 = fx.add_interface("mon0")  # same name, different interface ID
fx.add_packet(if0, 1_000_000, packets[0])
fx.add_packet(if0, 2_000_000, packets[1])
fx.add_packet(if1, 3_000_000, packets[2])
fx.write("/workspace/tmp_pcaps/split.pcapng")

from scapy.sendrecv import sniff
from scapy.sessions import TCPSession
from scapy.layers.http import HTTPRequest

for mode in (None, "report"):
    session = TCPSession(ambiguity=mode)
    out = sniff(offline="/workspace/tmp_pcaps/split.pcapng", session=session)
    http = [p for p in out if HTTPRequest in p]
    print("ambiguity=%r -> %d HTTP message(s)" % (mode, len(http)))
    for p in http:
        print("   Path=%r body=%r source=%r" % (
            p[HTTPRequest].Path,
            bytes(p[HTTPRequest].payload),
            getattr(p, "capture_source", None),
        ))
    if mode == "report":
        session.finish()
        for d in session.diagnostics:
            print("   diag:", d.summary())
