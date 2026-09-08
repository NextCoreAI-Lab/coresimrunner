"""Offline check for the SIP-over-TCP endpoint in GtpUTunnel.

No sockets and no core network: a bare GtpUTunnel is assembled with
object.__new__ so __init__'s socket binds are skipped, _send_gtpu is replaced
by a recorder, and hand-crafted inner IPv4/TCP segments are fed straight into
_handle_tcp_segment exactly the way _recv_loop feeds them.
"""
import os
import sys
import queue
import socket
import struct
import threading

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from ims.vonr_session import GtpUTunnel  # noqa: E402

UE_IP = "172.29.0.10"
PCSCF = "172.22.0.21"
PORT = 5060
SYN, ACK, PSH, FIN, RST = 0x02, 0x10, 0x08, 0x01, 0x04

sent = []       # outbound segments recorded from the stubbed _send_gtpu
requests = []   # inbound SIP requests handed to _handle_inbound_request


def make_tunnel():
    t = object.__new__(GtpUTunnel)
    t.ue_ims_ip = UE_IP
    t.sip_src_port = PORT
    t.qfi = 5
    t.teid = 0x9E66
    t.upf_ip = "172.22.0.8"
    t.upf_port = 2152
    t.SIP_PMTU_BUDGET = 1428
    t._tcp_lock = threading.Lock()
    t._tcp_conns = {}
    t.tcp_connections = 0
    t._resp_queue = queue.Queue()
    t._ans_lock = threading.Lock()
    t.ans_rtp_port = 49002
    t.ans_contact_uuid = "ans-uuid"
    t.ans_sess_id = 1
    t.ans_sess_ver = 1
    t.ans_call_id = ""
    t.ans_to_tag = ""
    t.ans_alerted = t.ans_final_sent = t.ans_confirmed = t.ans_cancelled = False
    t.inbound_requests = []

    def rec_gtpu(inner, dst_ip, dst_port, proto_name="SIP", quiet=False):
        sent.append((inner, dst_ip, dst_port, proto_name, quiet))
        return len(inner)

    def rec_req(data, src_ip, src_port, tcp_key=None):
        requests.append((data, src_ip, src_port, tcp_key))

    t._send_gtpu = rec_gtpu
    t._handle_inbound_request = rec_req
    return t


def _chksum(src, dst, seg):
    pseudo = (socket.inet_aton(src) + socket.inet_aton(dst)
              + struct.pack("!BBH", 0, 6, len(seg)))
    blob = pseudo + seg
    if len(blob) % 2:
        blob += b"\x00"
    tot = sum(struct.unpack("!H", blob[i:i + 2])[0] for i in range(0, len(blob), 2))
    while tot >> 16:
        tot = (tot & 0xFFFF) + (tot >> 16)
    return (~tot) & 0xFFFF


def tcp_seg(seq, ack, flags, payload=b"", options=b"", sport=PORT):
    """Build an inner IPv4 packet carrying one TCP segment from the P-CSCF."""
    data_off = (5 + len(options) // 4) << 4
    hdr = struct.pack("!HHIIBBHHH", sport, PORT, seq, ack, data_off, flags,
                      16384, 0, 0)
    seg = hdr + options + payload
    seg = seg[:16] + struct.pack("!H", _chksum(PCSCF, UE_IP, seg)) + seg[18:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(seg), 1, 0, 64, 6, 0,
                     socket.inet_aton(PCSCF), socket.inet_aton(UE_IP))
    ip = ip[:10] + struct.pack("!H", GtpUTunnel._ip_checksum(ip)) + ip[12:]
    return ip + seg


def parse_out(rec):
    """Decode one recorded outbound segment and verify its TCP checksum."""
    inner, dst_ip, dst_port, proto, quiet = rec
    seg = inner[20:]
    sport, dport, seq, ack = struct.unpack("!HHII", seg[0:12])
    doff = ((seg[12] >> 4) & 0xF) * 4
    opts = seg[20:doff]
    payload = seg[doff:]
    # recomputing the checksum over the segment as sent must yield 0
    chk_ok = _chksum(UE_IP, dst_ip, seg) == 0
    return {"sport": sport, "dport": dport, "seq": seq, "ack": ack,
            "flags": seg[13], "opts": opts, "payload": payload,
            "chk_ok": chk_ok, "proto": proto, "quiet": quiet,
            "ip_proto": inner[9],
            "ip_total": struct.unpack("!H", inner[2:4])[0],
            "inner_len": len(inner)}


failures = []


def check(label, cond, detail=""):
    if cond:
        print(f"  ok   {label}")
    else:
        print(f"  FAIL {label} {detail}")
        failures.append(label)


INVITE = (
    b"INVITE sip:f8b8e4ef@172.29.0.10:5060;alias=172.29.0.10~5060~1 SIP/2.0\r\n"
    b"Via: SIP/2.0/UDP 172.22.0.21:5060;branch=z9hG4bKabc.1;rport\r\n"
    b"Via: SIP/2.0/UDP 172.29.0.10:5060;branch=z9hG4bKue.1\r\n"
    b"Record-Route: <sip:172.22.0.21:5060;lr>\r\n"
    b"From: <sip:13300000001@ims.mnc009.mcc460.3gppnetwork.org>;tag=mo1\r\n"
    b"To: <tel:13300000001>\r\n"
    b"CSeq: 3 INVITE\r\n"
    b"Call-ID: term-call-id@172.29.0.10\r\n"
    b"Max-Forwards: 68\r\n"
    b"Contact: <sip:mo-uuid@172.29.0.10:5060>\r\n"
)
# pad with a body big enough to force the message across two MSS-sized segments
sdp = (b"v=0\r\no=- 1 1 IN IP4 172.22.0.16\r\ns=-\r\nc=IN IP4 172.22.0.16\r\n"
       b"t=0 0\r\nm=audio 49000 RTP/AVP 104 96\r\n"
       b"a=rtpmap:104 AMR-WB/16000/1\r\na=rtpmap:96 telephone-event/16000\r\n")
sdp += b"".join(b"a=candidate:%d 1 UDP 2130706431 172.22.0.16 %d typ host\r\n"
                % (i, 49000 + i) for i in range(1, 13))
INVITE += b"Content-Type: application/sdp\r\nContent-Length: %d\r\n\r\n" % len(sdp)
INVITE += sdp

print(f"INVITE under test: {len(INVITE)} B (spans "
      f"{(len(INVITE) + 1299) // 1300} MSS-sized segments)")

t = make_tunnel()

# --- 1. handshake -------------------------------------------------------
print("\n[1] TCP handshake")
sent.clear()
t._handle_tcp_segment(tcp_seg(1000, 0, SYN), PCSCF, 20)
check("SYN produced exactly one outbound segment", len(sent) == 1, f"got {len(sent)}")
o = parse_out(sent[0])
check("reply is SYN|ACK", o["flags"] == SYN | ACK, f"flags=0x{o['flags']:02x}")
check("ack number is peer ISS+1", o["ack"] == 1001, f"ack={o['ack']}")
check("TCP checksum valid", o["chk_ok"])
check("inner protocol is TCP", o["ip_proto"] == 6, f"proto={o['ip_proto']}")
check("advertises MSS option", o["opts"] == struct.pack("!BBH", 2, 4, 1300),
      f"opts={o['opts'].hex()}")
check("tagged as TCP on the tunnel", o["proto"] == "TCP", o["proto"])
check("connection registered", len(t._tcp_conns) == 1)
check("tcp_connections counted", t.tcp_connections == 1)
key = next(iter(t._tcp_conns))
check("key is (peer_ip, peer_port, our_port)", key == (PCSCF, PORT, PORT), str(key))
our_isn = t._tcp_conns[key]["snd_nxt"]

sent.clear()
t._handle_tcp_segment(tcp_seg(1001, our_isn, ACK), PCSCF, 20)
check("bare ACK produces no outbound segment", len(sent) == 0, f"got {len(sent)}")
check("state is ESTABLISHED", t._tcp_conns[key]["state"] == "ESTABLISHED",
      t._tcp_conns[key]["state"])

# --- 2. a SIP request spanning two segments -----------------------------
print("\n[2] SIP request reassembly across segments (RFC 3261 7.4.1)")
requests.clear()
sent.clear()
half = 1300
t._handle_tcp_segment(tcp_seg(1001, our_isn, PSH | ACK, INVITE[:half]), PCSCF, 20)
check("first fragment ACKed", len(sent) == 1 and parse_out(sent[0])["flags"] == ACK,
      f"got {len(sent)}")
check("ACK number advanced by the payload", parse_out(sent[0])["ack"] == 1001 + half)
check("incomplete message not dispatched", len(requests) == 0, f"got {len(requests)}")

sent.clear()
t._handle_tcp_segment(tcp_seg(1001 + half, our_isn, PSH | ACK, INVITE[half:]),
                      PCSCF, 20)
check("second fragment ACKed", len(sent) == 1)
check("complete message dispatched once", len(requests) == 1, f"got {len(requests)}")
if requests:
    data, src_ip, src_port, tcp_key = requests[0]
    check("reassembled bytes are exact", data == INVITE,
          f"{len(data)} vs {len(INVITE)}")
    check("source attributed to the P-CSCF", (src_ip, src_port) == (PCSCF, PORT),
          f"{src_ip}:{src_port}")
    check("tcp_key passed so the reply uses TCP", tcp_key == key, str(tcp_key))
check("receive buffer drained", t._tcp_conns[key]["rx"] == b"")

# --- 3. retransmission must not double-deliver --------------------------
print("\n[3] retransmission handling")
requests.clear()
sent.clear()
t._handle_tcp_segment(tcp_seg(1001, our_isn, PSH | ACK, INVITE[:half]), PCSCF, 20)
check("duplicate re-ACKed", len(sent) == 1 and parse_out(sent[0])["flags"] == ACK)
check("duplicate not dispatched again", len(requests) == 0, f"got {len(requests)}")
check("rcv_nxt unchanged by the duplicate",
      t._tcp_conns[key]["rcv_nxt"] == 1001 + len(INVITE),
      str(t._tcp_conns[key]["rcv_nxt"]))

# --- 4. application data is segmented to the MSS ------------------------
print("\n[4] outbound segmentation to MSS")
sent.clear()
blob = b"SIP/2.0 183 Session Progress\r\n" + b"X" * 2970
check("send reported success", t._tcp_send_appdata(key, blob) is True)
check("split into ceil(len/MSS) segments", len(sent) == 3, f"got {len(sent)}")
sizes = [len(parse_out(r)["payload"]) for r in sent]
check("segment sizes are 1300/1300/remainder", sizes == [1300, 1300, len(blob) - 2600],
      str(sizes))
check("all outbound checksums valid", all(parse_out(r)["chk_ok"] for r in sent))
check("all outbound are PSH|ACK", all(parse_out(r)["flags"] == PSH | ACK for r in sent))
check("sequence numbers advance contiguously",
      [parse_out(r)["seq"] for r in sent] ==
      [our_isn, our_isn + 1300, our_isn + 2600])
biggest = max(parse_out(r)["inner_len"] for r in sent)
check("every inner packet fits the 1500 B MTU", biggest <= 1500, f"{biggest} B")
sent.clear()
check("sending to a dead connection is refused",
      t._tcp_send_appdata((PCSCF, 1, 2), b"x") is False)

# --- 5. a response goes to the queue, not the request handler -----------
print("\n[5] inbound SIP response over TCP")
requests.clear()
resp = (b"SIP/2.0 183 Session Progress\r\nVia: SIP/2.0/UDP 172.29.0.10:5060;"
        b"branch=z9hG4bKmo.1\r\nCall-ID: mo-call-id@172.29.0.10\r\n"
        b"CSeq: 3 INVITE\r\nContent-Length: 0\r\n\r\n")
seq = t._tcp_conns[key]["rcv_nxt"]
t._handle_tcp_segment(tcp_seg(seq, our_isn, PSH | ACK, resp), PCSCF, 20)
check("response not treated as a request", len(requests) == 0, f"got {len(requests)}")
check("response queued for wait_response", t._resp_queue.qsize() == 1,
      str(t._resp_queue.qsize()))
check("queued bytes are exact", t._resp_queue.get_nowait() == resp)

# --- 6. teardown --------------------------------------------------------
print("\n[6] teardown")
seq = t._tcp_conns[key]["rcv_nxt"]
sent.clear()
t._handle_tcp_segment(tcp_seg(seq, our_isn, FIN | ACK), PCSCF, 20)
check("FIN answered with FIN|ACK", len(sent) == 1
      and parse_out(sent[0])["flags"] == FIN | ACK)
check("connection state dropped", key not in t._tcp_conns)
sent.clear()
t._handle_tcp_segment(tcp_seg(2000, 0, ACK), PCSCF, 20)
check("stray segment after close is reset", len(sent) == 1
      and parse_out(sent[0])["flags"] == RST | ACK,
      f"got {[hex(parse_out(r)['flags']) for r in sent]}")

# --- 7. checksum known-answer ------------------------------------------
print("\n[7] checksum known-answer")
# a segment whose checksum field is filled must validate to 0
seg = struct.pack("!HHIIBBHHH", 5060, 5060, 1, 1, 5 << 4, ACK, 8192, 0, 0)
seg = seg[:16] + struct.pack("!H", _chksum(UE_IP, PCSCF, seg)) + seg[18:]
check("filled checksum validates", _chksum(UE_IP, PCSCF, seg) == 0)
check("tunnel's own routine agrees with the reference",
      t._tcp_checksum(UE_IP, PCSCF, seg[:16] + b"\x00\x00" + seg[18:])
      == struct.unpack("!H", seg[16:18])[0])
check("odd-length payload handled", isinstance(t._tcp_checksum(UE_IP, PCSCF, b"abc"), int))

print()
if failures:
    print(f"{len(failures)} CHECK(S) FAILED: {failures}")
    sys.exit(1)
print("ALL OFFLINE TCP CHECKS PASSED")
