#!/usr/bin/env python3
"""
VoNR (Voice over New Radio) Session Establishment.

Implements the complete IMS SIP registration and VoNR call flow
by sending SIP messages through the UPF GTP-U tunnel to the P-CSCF.

Flow (from pcap 5GVoNR2.pcap analysis):
  1. UE 5G NAS registration  (internet + ims PDU sessions)
  2. SIP REGISTER → P-CSCF → I-CSCF → S-CSCF (empty auth)
  3. 401 Unauthorized ← S-CSCF (nonce, ck, ik, algorithm=AKAv1-MD5)
  4. SIP REGISTER → P-CSCF → I-CSCF → S-CSCF (with AKA response)
  5. 200 OK ← S-CSCF (registration complete)
  6. SUBSCRIBE/NOTIFY (registration state)
  7. INVITE → 100 → 183 → PRACK → UPDATE → 180 → 200 → ACK  (VoNR call)

Network topology (from sa-vonr-deploy-2.7.7-embedded.yaml):
  UPF:     172.22.0.8   (GTP-U port 2152)
  P-CSCF:  172.22.0.21  (SIP port 5060 TCP/UDP)
  I-CSCF:  172.22.0.19  (port 4060)
  S-CSCF:  172.22.0.20  (port 6060)
  DNS:     172.22.0.15
  UE IMS:  172.29.x.x   (from UE_IPV4_IMS=172.29.0.0/16)
"""

import sys
import time
import struct
import socket
import hashlib
import base64
import re
import uuid
import random
import threading
import queue
from typing import Optional, Tuple, Dict, Any, List

from loguru import logger

# CryptoMobile comes from pip (git+https://github.com/mitshell/CryptoMobile.git),
# see requirements.txt.
try:
    from CryptoMobile.Milenage import Milenage
except ImportError:
    logger.warning("CryptoMobile not available; IMS AKA will not work")


# ---------------------------------------------------------------------------
# SIP message construction helpers
# ---------------------------------------------------------------------------

def _gen_branch() -> str:
    """Generate a random Via branch parameter (must start with z9hG4bK)."""
    return f"z9hG4bK{random.randint(1000000000, 9999999999)}"


def _gen_call_id(local_ip: str) -> str:
    """Generate a SIP Call-ID."""
    return f"{random.randint(1000000000, 9999999999)}_{random.randint(1000000000, 9999999999)}@{local_ip}"


def _gen_tag() -> str:
    """Generate a random From tag."""
    return str(random.randint(1000000000, 9999999999))


def _gen_contact_uuid() -> str:
    """Generate a unique contact user part."""
    return str(uuid.uuid4())


def build_sip_register(
    ue_ip: str,
    ue_port: int,
    imsi: str,
    ims_domain: str,
    pcscf_host: str,
    branch: str,
    call_id: str,
    from_tag: str,
    cseq: int,
    contact_uuid: str,
    imei: str = "86196306-248724-0",
    expires: int = 600000,
    auth_header: str = "",
    transport: str = "UDP",
    sec_agree: bool = False,
) -> str:
    """Build a SIP REGISTER request per 3GPP TS 24.229.

    By default (``sec_agree=False``) a compact plain IMS-AKA REGISTER is
    produced: the 3GPP IPsec ``Security-Client`` header and the ``sec-agree``
    Require/Proxy-Require/Supported tokens are omitted. Two reasons:

      1. MTU - the full sec-agree variant (six ipsec-3gpp mechanisms) exceeds
         ~1.6 KB. Encapsulated in GTP-U it cannot be forwarded by the UPF
         toward the P-CSCF within the 1500-byte path MTU, so the UPF answers
         with ICMP Type 3 Code 4 ("Fragmentation Needed") and the REGISTER
         never reaches the P-CSCF. The compact form is ~0.9 KB and fits.
      2. IPsec - this tool performs no IPsec, so advertising ``Security-Client``
         only makes the P-CSCF (built WITH_IPSEC) expect an ESP security
         association that will never be established.

    Pass ``sec_agree=True`` to emit the full IPsec-negotiation REGISTER.
    """

    from_uri = f"sip:{imsi}@{ims_domain}"
    to_uri = from_uri
    contact_uri = f"sip:{contact_uuid}@{ue_ip}:{ue_port}"

    msg = (
        f"REGISTER sip:{ims_domain} SIP/2.0\r\n"
        f"Via: SIP/2.0/{transport} {ue_ip}:{ue_port};branch={branch}\r\n"
        f"From: <{from_uri}>;tag={from_tag}\r\n"
        f"To: <{to_uri}>\r\n"
        f"CSeq: {cseq} REGISTER\r\n"
        f"Call-ID: {call_id}\r\n"
        f"Max-Forwards: 70\r\n"
        f"Contact: <{contact_uri}>;"
        f'+g.3gpp.accesstype="cellular2";audio;+g.3gpp.smsip;video;'
        f'+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";'
        f'+sip.instance="<urn:gsma:imei:{imei}>"\r\n'
        f"Expires: {expires}\r\n"
    )

    security_client = ""
    if sec_agree:
        # Full 3GPP IPsec security negotiation (TS 33.203): six mechanism
        # combinations. Only emitted on request; completing it requires an
        # IPsec-capable client.
        spi_c = random.randint(100000000, 999999999)
        spi_s = random.randint(100000000, 999999999)
        port_c = ue_port + 2
        port_s = ue_port + 1
        algs = ['hmac-md5-96', 'hmac-sha-1-96']
        ealgs = ['des-ede3-cbc', 'aes-cbc', 'null']
        mechanisms = []
        for alg in algs:
            for ealg in ealgs:
                mechanisms.append(
                    f'ipsec-3gpp; alg={alg}; ealg={ealg}; '
                    f'spi-c={spi_c}; spi-s={spi_s}; '
                    f'port-c={port_c}; port-s={port_s}'
                )
        security_client = 'Security-Client: ' + ','.join(mechanisms)
        msg += (
            f"Require: sec-agree\r\n"
            f"Proxy-Require: sec-agree\r\n"
            f"Supported: path,sec-agree\r\n"
        )
    else:
        msg += f"Supported: path\r\n"

    msg += (
        f"Allow: INVITE,BYE,CANCEL,ACK,NOTIFY,UPDATE,PRACK,INFO,MESSAGE,OPTIONS\r\n"
    )

    if auth_header:
        msg += f"{auth_header}\r\n"
    else:
        msg += (
            f'Authorization: Digest uri="sip:{ims_domain}",'
            f'username="{imsi}@{ims_domain}",response="",'
            f'realm="{ims_domain}",nonce=""\r\n'
        )

    msg += f"User-Agent: CoreSimRunner-VoNR/1.0\r\n"
    if security_client:
        msg += f"{security_client}\r\n"
    msg += (
        f"Content-Length: 0\r\n"
        f"\r\n"
    )
    return msg


def build_sip_invite(
    ue_ip: str,
    ue_port: int,
    caller_imsi: str,
    caller_phone: str,
    callee_phone: str,
    ims_domain: str,
    branch: str,
    call_id: str,
    from_tag: str,
    cseq: int,
    contact_uuid: str,
    rtp_ip: str,
    rtp_port: int,
    sdp_session_id: int = 4,
    sdp_version: int = 1000,
) -> str:
    """Build a SIP INVITE for VoNR (MMTel) call with SDP offer."""

    from_uri = f"sip:{caller_phone}@{ims_domain}"
    to_uri = f"tel:{callee_phone};phone-context={ims_domain}"
    contact_uri = f"sip:{contact_uuid}@{ue_ip}:{ue_port}"

    # SDP offer (matches pcap: audio AMR-WB/AMR-NB with QoS precondition)
    sdp = (
        f"v=0\r\n"
        f"o=- {sdp_session_id} {sdp_version} IN IP4 {rtp_ip}\r\n"
        f"s=-\r\n"
        f"c=IN IP4 {rtp_ip}\r\n"
        # Bandwidth lines at session level only: repeating b=AS/b=RS/b=RR inside
        # the media description is redundant (RFC 8866 inherits session-level
        # values) and costs 30 bytes of the GTP-U path-MTU budget.
        f"b=AS:41\r\n"
        f"b=RS:600\r\n"
        f"b=RR:2000\r\n"
        f"t=0 0\r\n"
        f"m=audio {rtp_port} RTP/AVP 104 102 96 97\r\n"
        f"a=curr:qos local none\r\n"
        f"a=curr:qos remote none\r\n"
        f"a=des:qos mandatory local sendrecv\r\n"
        f"a=des:qos optional remote sendrecv\r\n"
        f"a=maxptime:240\r\n"
        f"a=rtpmap:104 AMR-WB/16000/1\r\n"
        f"a=fmtp:104 mode-change-capability=2;max-red=220\r\n"
        f"a=rtpmap:102 AMR/8000/1\r\n"
        f"a=fmtp:102 mode-change-capability=2;max-red=220\r\n"
        f"a=rtpmap:96 telephone-event/16000\r\n"
        f"a=rtpmap:97 telephone-event/8000\r\n"
        f"a=ptime:20\r\n"
    )

    sdp_bytes = sdp.encode()

    msg = (
        f"INVITE sip:{callee_phone}@{ims_domain};user=phone SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {ue_ip}:{ue_port};branch={branch}\r\n"
        f"From: <{from_uri}>;tag={from_tag}\r\n"
        f"To: <{to_uri}>\r\n"
        f"CSeq: {cseq} INVITE\r\n"
        f"Call-ID: {call_id}\r\n"
        f"Max-Forwards: 70\r\n"
        # Audio-only MMTEL feature tags: advertising ";video" / mid-call /
        # srvcc-alerting would make the S-CSCF's Accept-Contact matching treat
        # this UE as a video-capable target, which the SDP offer contradicts.
        f"Contact: <{contact_uri}>;"
        f'+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio\r\n'
        f"P-Access-Network-Info: 3GPP-NR-TDD;utran-cell-id-3gpp=4600900000100066C000\r\n"
        f"Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,MESSAGE,OPTIONS\r\n"
        f"Content-Type: application/sdp\r\n"
        f"P-Preferred-Service: urn:urn-7:3gpp-service.ims.icsi.mmtel\r\n"
        f'Accept-Contact: *;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio\r\n'
        f"Supported: 100rel,precondition\r\n"
        f"User-Agent: CoreSimRunner-VoNR/1.0\r\n"
        # Deliberately absent, per TS 24.229: P-Asserted-Identity and
        # P-Charging-Vector are inserted by the network (P-CSCF / S-CSCF) and
        # must never be originated by the UE; P-Visited-Network-ID only belongs
        # in a roaming REGISTER. Dropping them is both more correct and ~220
        # bytes smaller, which matters for the GTP-U path-MTU budget (send_sip).
        f"Content-Length: {len(sdp_bytes)}\r\n"
        f"\r\n"
    )
    return msg + sdp


def build_sip_ack(
    ue_ip: str,
    ue_port: int,
    from_uri: str,
    to_uri: str,
    to_tag: str,
    from_tag: str,
    call_id: str,
    cseq: int,
    branch: str,
    target_uri: str,
    route_hdr: str = "",
) -> str:
    """Build a SIP ACK."""
    msg = (
        f"ACK {target_uri} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {ue_ip}:{ue_port};branch={branch}\r\n"
        f"From: <{from_uri}>;tag={from_tag}\r\n"
        f"To: <{to_uri}>;tag={to_tag}\r\n"
        f"CSeq: {cseq} ACK\r\n"
        f"Call-ID: {call_id}\r\n"
        f"Max-Forwards: 70\r\n"
        f"{route_hdr}"
        f"Content-Length: 0\r\n"
        f"\r\n"
    )
    return msg


def build_sip_bye(
    ue_ip: str,
    ue_port: int,
    from_uri: str,
    to_uri: str,
    to_tag: str,
    from_tag: str,
    call_id: str,
    cseq: int,
    branch: str,
    target_uri: str,
    route_hdr: str = "",
) -> str:
    """Build a SIP BYE."""
    msg = (
        f"BYE {target_uri} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {ue_ip}:{ue_port};branch={branch}\r\n"
        f"From: <{from_uri}>;tag={from_tag}\r\n"
        f"To: <{to_uri}>;tag={to_tag}\r\n"
        f"CSeq: {cseq} BYE\r\n"
        f"Call-ID: {call_id}\r\n"
        f"Max-Forwards: 70\r\n"
        f"{route_hdr}"
        f"Content-Length: 0\r\n"
        f"\r\n"
    )
    return msg


# ---------------------------------------------------------------------------
# SMS over IMS (3GPP TS 24.341) helpers
# ---------------------------------------------------------------------------

def _encode_sms_address(digits: str, international: bool = True) -> bytes:
    """
    Encode a phone number into TS 24.011 / TS 23.040 address-value format:
        [type-of-address octet][BCD-swapped digits, 0xF filler if odd length]

    type-of-address: 0x91 = international (E.164), 0x81 = national / unknown.
    Example: "10086" -> 91 01 80 F6
    """
    d = "".join(c for c in str(digits) if c.isdigit())
    toa = 0x91 if international else 0x81
    if not d:
        return bytes([toa])
    if len(d) % 2:
        d += "F"
    out = bytearray([toa])
    for i in range(0, len(d), 2):
        lo = 0xF if d[i] == "F" else int(d[i])
        hi = 0xF if d[i + 1] == "F" else int(d[i + 1])
        out.append((hi << 4) | lo)
    return bytes(out)


def build_rp_data_sms(
    sms_text: str,
    dest_number: str,
    smsc_number: str,
    rp_ref: int = 1,
    originator_number: str = "",
) -> bytes:
    """
    Build a mobile-originated RP-DATA PDU carrying an SMS-SUBMIT TPDU.

    Layers: 3GPP TS 24.011 (RP) wrapping TS 23.040 (TP). This is exactly the
    body placed inside the SIP MESSAGE used for SMS over IMS (TS 24.341).

    Args:
        sms_text:          message payload (GSM 7-bit default alphabet)
        dest_number:       recipient -> TP-Destination-Address (TP-DA)
        smsc_number:       SMSC / IP-SM-GW -> RP-Destination-Address
        rp_ref:            RP reference (transaction id, 0..127)
        originator_number: optional RP-Originator-Address (UE's own number);
                           left empty by default so the network infers it from
                           the IMS identity (P-Asserted-Identity)

    Returns:
        Encoded RP-DATA PDU bytes.
    """
    try:
        from pycrate_mobile.TS24011_PPSMS import RP_DATA_MO
        from pycrate_mobile.TS23040_SMS import SMS_SUBMIT
    except ImportError as e:  # pragma: no cover - pycrate is a hard dep
        raise RuntimeError(f"pycrate SMS modules unavailable: {e}")

    # --- TP layer: SMS-SUBMIT (pycrate auto-computes TP-DA Len and TP-UDL) ---
    tp = SMS_SUBMIT()
    tp["TP_MR"].set_val(rp_ref & 0xFF)
    tp["TP_DA"]["Num"].set_val(str(dest_number))
    tp["TP_UD"]["UD"].set_val(sms_text)
    tpdu = tp.to_bytes()

    # --- RP layer: RP-DATA (MO) ---
    rp = RP_DATA_MO()
    rp["Ref"].set_val(rp_ref & 0x7F)
    if originator_number:
        oa = _encode_sms_address(originator_number)
        rp["RPOriginatorAddress"]["V"].set_val(oa)
        rp["RPOriginatorAddress"]["L"].set_val(len(oa))
    da = _encode_sms_address(smsc_number)
    rp["RPDestinationAddress"]["V"].set_val(da)
    rp["RPDestinationAddress"]["L"].set_val(len(da))
    rp["RPUserData"]["V"].set_val(tpdu)
    rp["RPUserData"]["L"].set_val(len(tpdu))
    return rp.to_bytes()


def build_sip_message_sms(
    ue_ip: str,
    ue_port: int,
    from_uri: str,
    smsc_uri: str,
    branch: str,
    call_id: str,
    from_tag: str,
    cseq: int,
    rp_data: bytes,
) -> bytes:
    """
    Build a SIP MESSAGE request carrying an RP-DATA body for SMS over IMS
    (3GPP TS 24.341). The Request-URI/To address the IP-SM-GW (SMSC).

    Returns raw bytes because the body (RP-DATA) is binary; Content-Type is
    the IANA-registered 'application/vnd.3gpp.sms' mandated by TS 24.341.
    """
    headers = (
        f"MESSAGE {smsc_uri} SIP/2.0\r\n"
        f"Via: SIP/2.0/UDP {ue_ip}:{ue_port};branch={branch}\r\n"
        f"From: <{from_uri}>;tag={from_tag}\r\n"
        f"To: <{smsc_uri}>\r\n"
        f"CSeq: {cseq} MESSAGE\r\n"
        f"Call-ID: {call_id}\r\n"
        f"Max-Forwards: 70\r\n"
        f"Content-Type: application/vnd.3gpp.sms\r\n"
        f"User-Agent: CoreSimRunner-SMS/1.0\r\n"
        f"Content-Length: {len(rp_data)}\r\n"
        f"\r\n"
    )
    return headers.encode() + rp_data


# ---------------------------------------------------------------------------
# SIP response parser (minimal)
# ---------------------------------------------------------------------------

def _hdr(headers: Dict[str, Any], name: str) -> str:
    """Case-insensitive single-value SIP header lookup.

    ``parse_sip_response``/``_parse_sip_request`` store headers under whatever
    capitalisation the sender used, and collapse repeats into a list, so a
    plain ``headers["Call-ID"]`` lookup is unreliable.
    """
    if not headers:
        return ""
    lname = name.lower()
    for key, value in headers.items():
        if key.lower() == lname:
            if isinstance(value, list):
                return value[0] if value else ""
            return value
    return ""


def _hdr_all(headers: Dict[str, Any], name: str) -> List[str]:
    """Every value of a possibly-repeated SIP header, in the order received.

    ``Record-Route`` and ``Via`` occur once per proxy that inserted them, and
    the order is significant, so the single-value ``_hdr`` is not enough.
    """
    if not headers:
        return []
    lname = name.lower()
    for key, value in headers.items():
        if key.lower() == lname:
            if isinstance(value, list):
                return list(value)
            return [value]
    return []


def _route_header(headers: Dict[str, Any], reverse: bool = True) -> str:
    """Render a dialog's Record-Route set as ``Route:`` header lines.

    RFC 3261 12.2.1.2: every in-dialog request must repeat the route set the
    UA learned when the dialog was formed, otherwise the proxies that
    Record-Routed themselves are bypassed. The P-CSCF's route[WITHINDLG] then
    fails loose_route() and answers "404 Not here" - which is exactly what the
    PRACK, UPDATE, ACK and BYE drew before this existed (an ACK is discarded
    silently rather than answered, so the terminating leg never saw it).

    ``reverse`` selects the direction. A UAC walks the Record-Route stack of
    the dialog-forming response bottom-up: its own P-CSCF was the first proxy
    to insert one and each later proxy inserts above it, so the UAC's first
    hop is the *last* entry. A UAS walks the same stack top-down.
    """
    values = _hdr_all(headers, "Record-Route")
    if not values:
        return ""
    uris: List[str] = []
    for value in values:
        # A single Record-Route line may hold a comma-separated list of URIs.
        found = re.findall(r"<[^>]*>", value)
        uris.extend(found if found else [value.strip()])
    # Reverse the URI list, not the list of header fields: one field can carry
    # several URIs, and reversing before expanding would leave those in place.
    if reverse:
        uris = uris[::-1]
    return "".join(f"Route: {u}\r\n" for u in uris)


# ----------------------------------------------------------------------
# RTP media (RFC 3550) carrying AMR comfort noise (RFC 4867)
# ----------------------------------------------------------------------

AMR_WB_CLOCK = 16000
AMR_NB_CLOCK = 8000

# RFC 4867 4.3: a bandwidth-efficient AMR payload is a 4-bit codec mode
# request, then one 6-bit ToC entry per frame (F | FT | Q), then the frame's
# bits, zero-padded out to the next octet boundary. FT=9 is the AMR-WB SID
# (comfort noise) frame, 40 bits wide; FT=8 is the AMR-NB SID, 39 bits.
# 4.3.1 says to send CMR=15 when the terminal has no mode preference.
# FT=15 (NO_DATA) is deliberately not used: 4.3.2 says packets containing
# only NO_DATA frames SHOULD NOT be transmitted.
_AMR_CMR_NO_REQUEST = 15
_AMR_WB_SID_FT, _AMR_WB_SID_BITS = 9, 40
_AMR_NB_SID_FT, _AMR_NB_SID_BITS = 8, 39


def build_amr_sid_payload(wideband: bool = True) -> bytes:
    """Build one RFC 4867 bandwidth-efficient AMR SID comfort-noise payload.

    The SID parameters are all zero, i.e. the quietest comfort noise the
    format can express. This is a well-formed AMR frame rather than filler, so
    a receiver or relay that does inspect the payload sees a valid stream.
    For AMR-WB the 4 + 6 + 40 bits pad to exactly 7 octets: f4 c0 00*5.
    """
    ft, bits = ((_AMR_WB_SID_FT, _AMR_WB_SID_BITS) if wideband
                else (_AMR_NB_SID_FT, _AMR_NB_SID_BITS))
    stream = f"{_AMR_CMR_NO_REQUEST:04b}"   # CMR
    stream += f"0{ft:04b}1"                 # ToC: F=0 (last frame), FT, Q=1
    stream += "0" * bits                    # the SID frame itself
    stream += "0" * ((8 - len(stream) % 8) % 8)
    return bytes(int(stream[i:i + 8], 2) for i in range(0, len(stream), 8))


def build_rtp_packet(seq: int, timestamp: int, ssrc: int, payload_type: int,
                     payload: bytes, marker: bool = False) -> bytes:
    """Build one RTP packet: the RFC 3550 5.1 fixed 12-octet header + payload.

    Version 2, no padding, no header extension and an empty CSRC list, so the
    first octet is the constant 0x80. The marker bit stays clear: RFC 4867 4.2
    sets it on the first packet of a talkspurt, and a continuous comfort-noise
    stream never has one.
    """
    return (struct.pack("!BBHII",
                        0x80,
                        (0x80 if marker else 0x00) | (payload_type & 0x7F),
                        seq & 0xFFFF,
                        timestamp & 0xFFFFFFFF,
                        ssrc & 0xFFFFFFFF)
            + payload)


def parse_sdp_media(sdp: str) -> Optional[Dict[str, Any]]:
    """Learn the remote media endpoint from an SDP offer or answer.

    Returns None when there is nothing to send to: an empty body, no m=audio
    line, no connection address, or a port of 0, which RFC 3264 5.1 uses to
    reject a stream. Codec preference mirrors _build_sdp_answer - AMR-WB first,
    then AMR-NB - and telephone-event payload types are never chosen, since a
    DTMF payload type carrying continuous frames would be nonsense.
    """
    if not sdp:
        return None

    session_addr = media_addr = ""
    in_media = False
    port, pts, rtpmap, ptime = 0, [], {}, 20

    for raw in sdp.splitlines():
        line = raw.strip()
        if line.startswith("c=IN IP4 "):
            # A media-level c= overrides the session-level one (RFC 8866).
            value = line[len("c=IN IP4 "):].split("/")[0].strip()
            if in_media:
                media_addr = value
            else:
                session_addr = value
        elif line.startswith("m=audio "):
            in_media = True
            fields = line.split()
            try:
                port = int(fields[1])
            except (IndexError, ValueError):
                return None
            pts = fields[3:]
        elif line.startswith("a=rtpmap:"):
            pt, _, enc = line[len("a=rtpmap:"):].partition(" ")
            rtpmap[pt] = enc.strip()
        elif line.startswith("a=ptime:"):
            try:
                ptime = int(line[len("a=ptime:"):].strip())
            except ValueError:
                pass

    chosen = None
    for preferred in ("AMR-WB", "AMR"):
        for pt in pts:
            if rtpmap.get(pt, "").upper().startswith(preferred):
                chosen = pt
                break
        if chosen:
            break
    if chosen is None:
        chosen = next((pt for pt in pts
                       if not rtpmap.get(pt, "").lower()
                       .startswith("telephone-event")), None)

    addr = media_addr or session_addr
    if chosen is None or port == 0 or not addr:
        return None

    encoding = rtpmap.get(chosen, "")
    wideband = encoding.upper().startswith("AMR-WB")
    clock = AMR_WB_CLOCK if wideband else AMR_NB_CLOCK
    parts = encoding.split("/")
    if len(parts) >= 2 and parts[1].isdigit():
        clock = int(parts[1])          # the rtpmap clock rate is authoritative

    return {"addr": addr, "port": port, "pt": int(chosen),
            "encoding": encoding or "AMR-WB", "clock": clock,
            "ptime": ptime, "wideband": wideband,
            "is_amr": encoding.upper().startswith("AMR")}


class _RtpStream:
    """One unidirectional comfort-noise RTP stream over the GTP-U tunnel.

    Sends a packet every ptime interval - 50 per second at the negotiated
    20 ms, which is the cadence a real VoNR UE holds during a silent period.
    There is no encoder and no jitter buffer here: the payload is the RFC 4867
    SID frame from build_amr_sid_payload(), which is enough to prove the media
    path end to end (rtpengine relays it, the far leg receives and counts it)
    without pulling in an AMR codec.
    """

    def __init__(self, tunnel, local_port: int, remote: Dict[str, Any],
                 ssrc: Optional[int] = None):
        self.tunnel = tunnel
        self.local_port = int(local_port)
        self.remote = remote
        self.ptype = int(remote["pt"])
        self.ptime_ms = max(20, int(remote.get("ptime", 20)))
        self.clock = int(remote.get("clock", AMR_WB_CLOCK))
        self.ssrc = random.getrandbits(32) if ssrc is None else int(ssrc)
        # RFC 3550 5.1: both the sequence number and the timestamp start at
        # random values so a receiver cannot predict them.
        self.seq = random.getrandbits(16)
        self.timestamp = random.getrandbits(32)
        self.sent = 0
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        if remote.get("is_amr", True):
            self._payload = build_amr_sid_payload(remote.get("wideband", True))
        else:
            # A non-AMR codec was negotiated. An AMR frame would not decode, so
            # send zeros; the SDP this simulator offers only ever lists AMR,
            # AMR-WB and telephone-event, so this branch is a safety net.
            self._payload = b"\x00" * 8

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._run, daemon=True,
                                        name=f"rtp-{self.local_port}")
        self._thread.start()

    def _run(self) -> None:
        interval = self.ptime_ms / 1000.0
        # The timestamp advances by one packetisation interval of the sampling
        # clock: 320 for 20 ms of 16 kHz AMR-WB, 160 for AMR-NB.
        step = int(self.clock * interval)
        next_slot = time.time()
        while not self._stop.is_set():
            packet = build_rtp_packet(self.seq, self.timestamp, self.ssrc,
                                      self.ptype, self._payload)
            try:
                self.tunnel.send_rtp(packet, self.remote["addr"],
                                     int(self.remote["port"]), self.local_port)
            except Exception as e:
                logger.debug(f"RTP send to {self.remote['addr']}:"
                             f"{self.remote['port']} failed: {e}")
                return
            self.seq = (self.seq + 1) & 0xFFFF
            self.timestamp = (self.timestamp + step) & 0xFFFFFFFF
            self.sent += 1
            # Sleep until the next slot instead of a fixed interval, so send()
            # taking time does not stretch the stream below its nominal rate.
            next_slot += interval
            delay = next_slot - time.time()
            if delay > 0:
                self._stop.wait(delay)
            else:
                next_slot = time.time()

    def stop(self) -> int:
        """Stop the stream and return how many packets it sent."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        return self.sent


def parse_sip_response(data: bytes) -> Dict[str, Any]:
    """Parse a SIP response into a dictionary."""
    result = {"status_code": 0, "headers": {}, "body": ""}
    try:
        text = data.decode("utf-8", errors="replace")
        parts = text.split("\r\n\r\n", 1)
        header_section = parts[0]
        if len(parts) > 1:
            result["body"] = parts[1]

        lines = header_section.split("\r\n")
        if lines:
            status_line = lines[0]
            tokens = status_line.split(" ", 2)
            if len(tokens) >= 2:
                result["status_code"] = int(tokens[1])
                result["reason"] = tokens[2] if len(tokens) > 2 else ""

        for line in lines[1:]:
            if ":" in line:
                key, _, value = line.partition(":")
                key = key.strip()
                value = value.strip()
                if key in result["headers"]:
                    # Multiple headers with same name -> list
                    existing = result["headers"][key]
                    if isinstance(existing, list):
                        existing.append(value)
                    else:
                        result["headers"][key] = [existing, value]
                else:
                    result["headers"][key] = value
    except Exception as e:
        logger.warning(f"Failed to parse SIP response: {e}")
    return result


def parse_www_authenticate(header_value: str) -> Dict[str, str]:
    """Parse WWW-Authenticate header for IMS AKA."""
    params = {}
    # Remove 'Digest ' prefix
    if header_value.startswith("Digest "):
        header_value = header_value[7:]

    # Parse key=value or key="value" pairs
    import re
    for match in re.finditer(r'(\w+)=("([^"]*)"|([^,]*))', header_value):
        key = match.group(1)
        value = match.group(3) if match.group(3) is not None else match.group(4).strip()
        params[key] = value
    return params


# ---------------------------------------------------------------------------
# IMS AKA authentication (AKAv1-MD5 per RFC 3310)
# ---------------------------------------------------------------------------

def compute_ims_aka_response(
    nonce_b64: str,
    ki_hex: str,
    opc_hex: str,
    imsi: str,
    ims_domain: str,
    method: str = "REGISTER",
    uri: str = "",
) -> Tuple[str, str, str]:
    """
    Compute IMS AKA (AKAv1-MD5) digest response.

    Args:
        nonce_b64: Base64-encoded nonce from 401 challenge (contains RAND || AUTN)
        ki_hex: Subscriber permanent key K (hex string, 32 chars)
        opc_hex: OPc value (hex string, 32 chars)
        imsi: IMSI string (e.g. '460091234567894')
        ims_domain: IMS domain (e.g. 'ims.mnc009.mcc460.3gppnetwork.org')
        method: SIP method (e.g. 'REGISTER')
        uri: Request URI (e.g. 'sip:ims.mnc009.mcc460.3gppnetwork.org')

    Returns:
        Tuple of (response_hex, res_hex, ck_hex) for the Authorization header
    """
    K = bytes.fromhex(ki_hex)
    OPc = bytes.fromhex(opc_hex)

    # Decode nonce -> RAND (16 bytes) || AUTN (16 bytes)
    nonce_bytes = base64.b64decode(nonce_b64)
    if len(nonce_bytes) < 32:
        raise ValueError(f"Nonce too short ({len(nonce_bytes)} bytes), expected >= 32 (RAND||AUTN)")
    RAND = nonce_bytes[:16]
    AUTN = nonce_bytes[16:32]

    # Run Milenage. CryptoMobile's Milenage(OP) constructor takes the operator
    # variant OP, NOT OPc: it derives OPc = AES_K(OP) ^ OP internally. The
    # subscriber profile stores OPc directly, so it must be installed via
    # set_opc(); passing it to the constructor computes a different OPc and
    # therefore the wrong RES/CK/IK, which the S-CSCF rejects with a 403.
    mil = Milenage(None)
    mil.set_opc(OPc)
    # f1 = MAC-A, f2 = RES, f3 = CK, f4 = IK, f5 = AK
    (RES, CK, IK, AK) = mil.f2345(K, RAND)

    # Digest response per RFC 2617 + RFC 3310 (AKAv1-MD5):
    #   HA1 = MD5(username:realm:RES)   (RES as raw binary, NOT hex)
    #   HA2 = MD5(method:uri)
    #   response = MD5(HA1:nonce:HA2)

    username = f"{imsi}@{ims_domain}"
    if not uri:
        uri = f"sip:{ims_domain}"

    res_hex = RES.hex()

    # HA1 = MD5(username:realm:password). Per RFC 3310 the AKAv1-MD5 password is
    # the RES *binary string* (raw bytes). Kamailio ims_auth hashes the raw RES,
    # so the digest must too; using hex(RES) yields a different H(A1) and a
    # 403 Authentication Failed.
    ha1 = hashlib.md5(
        username.encode() + b":" + ims_domain.encode() + b":" + RES
    ).hexdigest()

    # HA2 = MD5(method:uri)
    ha2_str = f"{method}:{uri}"
    ha2 = hashlib.md5(ha2_str.encode()).hexdigest()

    # Response = MD5(HA1:nonce:HA2)
    # nonce here is the base64 string from the challenge
    response_str = f"{ha1}:{nonce_b64}:{ha2}"
    response = hashlib.md5(response_str.encode()).hexdigest()

    return response, res_hex, CK.hex()


# ---------------------------------------------------------------------------
# GTP-U tunnel for SIP
# ---------------------------------------------------------------------------

class GtpUTunnel:
    """Send and receive SIP messages through GTP-U tunnel to UPF."""

    GTPU_HEADER_LEN = 8  # basic GTP-U header: flags(1) + type(1) + length(2) + TEID(4)

    # TCP control flags, for the SIP-over-TCP endpoint below.
    TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK = 0x01, 0x02, 0x04, 0x08, 0x10
    # Advertised MSS. 1300 B keeps a segment (20 B inner IP + 20 B TCP + the
    # 12 B timestamp option the peer adds + payload) plus the 44 B of GTP-U and
    # outer IP/UDP encapsulation under the 1500 B bridge MTU, so nothing needs
    # fragmenting on either side.
    TCP_MSS = 1300
    TCP_WINDOW = 16384

    def __init__(self, upf_ip: str, teid: str, ue_ims_ip: str,
                 gnb_ip: str, upf_port: int = 2152, qfi: int = None,
                 src_port: int = 5060, ans_rtp_port: int = 49002):
        self.upf_ip = upf_ip
        self.upf_port = upf_port
        self.teid = int(teid, 16) if isinstance(teid, str) else teid
        self.ue_ims_ip = ue_ims_ip
        self.gnb_ip = gnb_ip
        # QFI for the TS 38.415 PDU Session Container carried on uplink G-PDUs.
        # A 5G/NR UPF drops uplink packets whose QFI does not match a QoS flow
        # (Open5GS: "[DROP] Off-filter G-PDU ... QFI:0"), so the extension
        # header is mandatory. None keeps the legacy bare GTP-U header.
        self.qfi = int(qfi) if qfi is not None else None
        # Stable inner UDP source port for every SIP request sent through this
        # tunnel. The P-CSCF (ims_registrar_pcscf) correlates a mobile-originated
        # request that carries no Contact header (e.g. the SMS-over-IMS MESSAGE)
        # back to the registration by the source IP:port it saw on the REGISTER.
        # A per-message random port makes that lookup fail ("getContactP(): No
        # contact-header found"), so the P-CSCF cannot apply the Service-Route
        # and answers 403 "You must register first with a S-CSCF". Keeping one
        # fixed port - matching the ue_port advertised in Via/Contact - lets the
        # P-CSCF match the contact and route the MESSAGE via the S-CSCF.
        self.sip_src_port = int(src_port) if src_port else 5060

        # Path-MTU budget, in bytes, for the SIP payload this tunnel can carry
        # in a single unfragmented datagram:
        #   1500 wire MTU - 28 outer IP/UDP - 8 GTP-U - 8 PDU Session Container
        #   - 28 inner IP/UDP = 1428.
        # A full MMTEL INVITE + SDP offer exceeds it, so the inner datagram is
        # sent with DF clear and the UPF fragments it toward the P-CSCF.
        self.SIP_PMTU_BUDGET = 1428

        # UDP socket for sending GTP-U to UPF
        # Bind to gnb_ip so UPF sees correct source IP for PDR matching
        self.send_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.send_sock.bind((gnb_ip, 0))
        self.send_sock.settimeout(5.0)

        # UDP socket for receiving GTP-U from UPF (downlink)
        self.recv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.recv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.recv_sock.bind((gnb_ip, upf_port))
        except OSError:
            # Fallback: bind to all interfaces if gnb_ip bind fails
            self.recv_sock.bind(('0.0.0.0', upf_port))
        self.recv_sock.settimeout(8.0)

        # Response buffer: a FIFO queue so provisional (1xx) and final
        # responses are consumed in arrival order without races.
        self._resp_queue = queue.Queue()
        self._recv_thread = None
        self._running = False

        # --- Terminating-side (callee) state -----------------------------
        # The deployed core has no application server, iFC or voicemail that
        # would answer a call, so to exercise a complete MMTEL flow the
        # simulator also has to produce the terminating leg. These attributes
        # track the one inbound INVITE dialog we are answering.
        self._ans_lock = threading.Lock()
        self.ans_rtp_port = int(ans_rtp_port) if ans_rtp_port else 49002
        self.ans_contact_uuid = _gen_contact_uuid()
        self.ans_sess_id = random.randint(1000000000, 9999999999)
        self.ans_sess_ver = random.randint(1000000000, 9999999999)
        self.ans_call_id = ""
        self.ans_to_tag = ""
        self.ans_alerted = False      # 180 Ringing sent
        self.ans_final_sent = False   # 200 OK sent
        self.ans_confirmed = False    # ACK received
        self.ans_cancelled = False    # CANCEL received - stop alerting
        # The four flags above describe the dialog that is live *right now*, and
        # an inbound BYE or CANCEL clears them so the next terminating INVITE
        # starts from a clean slate. The run summary has to report what
        # happened, not what is currently pending, so each transition is also
        # latched here and never cleared.
        self.ans_answered_once = False    # a 200 OK was sent for some INVITE
        self.ans_confirmed_once = False   # and that dialog was ACKed
        self.ans_closed_by_bye = False    # and then closed by an inbound BYE
        self.ans_cancelled_once = False   # or abandoned by an inbound CANCEL
        self.inbound_requests = []    # (method, Call-ID) log for reporting
        # Remote media endpoint learned from the inbound INVITE's SDP offer, so
        # the terminating leg can start sending once its dialog is ACKed.
        self.ans_remote_media: Optional[Dict[str, Any]] = None

        # --- Minimal SIP-over-TCP endpoint -------------------------------
        # The P-CSCF runs with "udp_mtu = 1300" and "udp_mtu_try_proto = TCP",
        # so any message it has to relay that exceeds 1300 B goes out over TCP
        # instead of UDP. A terminating INVITE whose SDP rtpengine has anchored
        # (ICE candidates added, c=/o= rewritten) is well past that, and so are
        # the 183/200 OK carrying the SDP answer back. The UPF still tunnels
        # those TCP segments toward the gNB inside GTP-U, so they arrive on this
        # very socket - but a UE that only speaks SIP/UDP can never answer them,
        # and the P-CSCF eventually gives up with 408 Request Timeout. TS 24.229
        # 5.1.2A requires a UE to support SIP over both UDP and TCP, so the
        # connection is terminated here with a small state machine. No kernel
        # socket is involved: the UE's IMS IP exists only inside the tunnel and
        # is never configured on a host interface.
        self._tcp_lock = threading.Lock()
        self._tcp_conns: Dict[tuple, Dict[str, Any]] = {}
        self.tcp_connections = 0      # accepted connections, for the summary

        # --- Media counters ---------------------------------------------
        # Kept on the tunnel because both directions cross it: _RtpStream
        # sends through send_rtp(), and rtpengine relays the far leg's media
        # back to us through _recv_loop(). The run summary reports these.
        self.rtp_tx_packets = 0
        self.rtp_tx_bytes = 0
        self.rtp_rx_packets = 0
        self.rtp_rx_bytes = 0
        # Active media streams, keyed by nothing: both legs push here so
        # close() can stop every sender even if a call path forgot to.
        self._rtp_streams: List[_RtpStream] = []

    def start_listener(self):
        """Start background thread to receive GTP-U responses."""
        self._running = True
        self._recv_thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._recv_thread.start()
        logger.info(f"GTP-U listener started on {self.gnb_ip}:{self.upf_port}")

    def _recv_loop(self):
        """Receive GTP-U packets from UPF and extract inner SIP payload."""
        while self._running:
            try:
                data, addr = self.recv_sock.recvfrom(65535)
                if len(data) < self.GTPU_HEADER_LEN:
                    continue
                # Parse GTP-U header
                flags = data[0]
                msg_type = data[1]
                length = struct.unpack("!H", data[2:4])[0]
                teid = struct.unpack("!I", data[4:8])[0]

                # Extract inner packet: skip the 8-byte mandatory GTP-U header,
                # then (when E/S/PN flags are set) the 4-byte optional field and
                # every extension header in the chain. A 5G downlink G-PDU
                # carries a PDU Session Container, so a fixed +4 is not enough -
                # walk the chain via each header's length + next-type octets.
                offset = self.GTPU_HEADER_LEN
                if flags & 0x07:  # E, S, or PN flags set
                    if len(data) < offset + 4:
                        continue
                    next_ext = data[offset + 3]   # Next Extension Header Type
                    offset += 4                   # seq(2) + npdu(1) + next_ext(1)
                    while next_ext != 0 and offset < len(data):
                        ext_len = data[offset]    # length in 4-octet units
                        if ext_len == 0:
                            break
                        span = ext_len * 4
                        if offset + span > len(data):
                            break
                        next_ext = data[offset + span - 1]
                        offset += span

                inner = data[offset:]
                if len(inner) < 20:
                    continue

                # Parse inner IP header
                ip_version = (inner[0] >> 4)
                if ip_version != 4:
                    continue
                ip_hdr_len = (inner[0] & 0x0F) * 4
                proto = inner[9]

                if proto == 17:  # UDP
                    udp_offset = ip_hdr_len
                    if len(inner) > udp_offset + 8:
                        src_port = struct.unpack("!H", inner[udp_offset:udp_offset+2])[0]
                        dst_port = struct.unpack("!H", inner[udp_offset+2:udp_offset+4])[0]
                        sip_data = inner[udp_offset+8:]
                        logger.debug(f"GTP-U recv: SIP from {addr[0]}:{src_port} -> {dst_port}, "
                                     f"TEID=0x{teid:08x}, len={len(sip_data)}")
                        if sip_data[:7] == b"SIP/2.0":
                            self._resp_queue.put(sip_data)
                        elif (len(sip_data) >= 12
                              and (sip_data[0] & 0xC0) == 0x80):
                            # RTP, not SIP: the first two bits of an RTP header
                            # are the version and are 2, so the octet is 0x80-
                            # 0x8f - never the start of a SIP method or status
                            # line. This is rtpengine relaying the far leg's
                            # media to us. Count and drop it: there is no
                            # jitter buffer or decoder. Without this guard the
                            # bytes fall into the branch below and are parsed
                            # as a SIP request, which logs garbage and can
                            # answer a media packet with a SIP response.
                            self._count_rtp(sip_data, dst_port)
                        else:
                            # Inbound SIP *request*: the network delivering to us
                            # (the SMSC's MT RP-ACK arrives as a MESSAGE, a
                            # terminating call arrives as an INVITE). Answer it
                            # here in the receive thread - the main thread is
                            # usually blocked in wait_response() on its own
                            # transaction - and keep it out of the response
                            # queue, where it would parse as a status-0 response
                            # and be returned to an unrelated caller.
                            inner_src = socket.inet_ntoa(inner[12:16])
                            self._handle_inbound_request(sip_data, inner_src, src_port)

                elif proto == 6:  # TCP
                    # SIP-over-TCP. The P-CSCF relays any message larger than
                    # its configured udp_mtu over TCP; see _handle_tcp_segment.
                    self._handle_tcp_segment(inner,
                                             socket.inet_ntoa(inner[12:16]),
                                             ip_hdr_len)

                elif proto == 1:  # ICMP
                    # The UPF returns ICMP when it cannot forward the inner
                    # packet toward the P-CSCF. Type 3 Code 4 ("Fragmentation
                    # Needed and DF set") means the SIP message exceeds the
                    # path MTU - surface it instead of silently ignoring, so a
                    # REGISTER timeout is explained in the log rather than
                    # looking like a missing SIP response.
                    if len(inner) >= ip_hdr_len + 8:
                        icmp_type = inner[ip_hdr_len]
                        icmp_code = inner[ip_hdr_len + 1]
                        logger.warning(
                            f"GTP-U recv: ICMP from {addr[0]} type={icmp_type} "
                            f"code={icmp_code} TEID=0x{teid:08x} "
                            f"(inner_len={len(inner)}). Type 3 code 4 = "
                            f"'Fragmentation Needed' - the SIP message exceeds "
                            f"the path MTU toward the P-CSCF."
                        )

            except socket.timeout:
                continue
            except Exception as e:
                if self._running:
                    logger.debug(f"GTP-U recv error: {e}")

    def send_sip(self, sip_message: str, dst_ip: str, dst_port: int = 5060) -> int:
        """
        Send a SIP message through GTP-U tunnel.

        Constructs: [GTP-U header][Inner IP/UDP/SIP payload]
        """
        sip_bytes = sip_message.encode() if isinstance(sip_message, str) else sip_message

        # Print every outbound SIP message in full (request line, headers and
        # body) so the dialled signalling can be inspected directly from the
        # log without attaching a packet capture.
        logger.info(
            f"SIP TX --> {dst_ip}:{dst_port} ({len(sip_bytes)} bytes)\n"
            + (sip_message if isinstance(sip_message, str)
               else sip_bytes.decode("utf-8", errors="replace")))

        if len(sip_bytes) > self.SIP_PMTU_BUDGET:
            logger.debug(
                f"SIP payload {len(sip_bytes)}B exceeds the {self.SIP_PMTU_BUDGET}B "
                f"GTP-U path-MTU budget - the inner datagram will be IP-fragmented "
                f"toward {dst_ip}:{dst_port}")

        # Build inner UDP packet
        udp_len = 8 + len(sip_bytes)
        udp_hdr = struct.pack("!HHHH",
                              self.sip_src_port,  # stable src port (matches Via/Contact)
                              dst_port,
                              udp_len,
                              0)  # checksum = 0 (optional for IPv4)

        inner_packet = self._build_inner_ip(17, udp_hdr + sip_bytes, dst_ip)
        return self._send_gtpu(inner_packet, dst_ip, dst_port, "SIP/UDP")

    def send_rtp(self, packet: bytes, dst_ip: str, dst_port: int,
                 src_port: int) -> int:
        """Send one RTP datagram through the tunnel.

        Same encapsulation as send_sip() but with the media source port rather
        than the SIP one: RTP and SIP are separate flows and rtpengine
        demultiplexes on the 5-tuple, so reusing sip_src_port would make our
        media look like it came from the signalling port the SDP never
        advertised. ``quiet=True`` keeps 50 packets a second out of the INFO
        log, where they would bury the SIP flow entirely.
        """
        udp_hdr = struct.pack("!HHHH", src_port, dst_port,
                              8 + len(packet), 0)   # checksum 0: optional in IPv4
        inner_packet = self._build_inner_ip(17, udp_hdr + packet, dst_ip)
        sent = self._send_gtpu(inner_packet, dst_ip, dst_port, "RTP", quiet=True)
        self.rtp_tx_packets += 1
        self.rtp_tx_bytes += len(packet)
        return sent

    def _count_rtp(self, packet: bytes, dst_port: int) -> None:
        """Account for inbound RTP so the summary can report media flow."""
        self.rtp_rx_packets += 1
        self.rtp_rx_bytes += len(packet)
        if self.rtp_rx_packets == 1:
            pt = packet[1] & 0x7F
            logger.info(f"  <- first inbound RTP on port {dst_port}: "
                        f"PT={pt}, {len(packet)}B (media flowing)")
        elif self.rtp_rx_packets % 100 == 0:
            logger.debug(f"  <- {self.rtp_rx_packets} inbound RTP packets")

    def _build_inner_ip(self, proto: int, transport: bytes, dst_ip: str) -> bytes:
        """Build the tunnelled IPv4 packet carrying a UDP datagram or TCP segment."""
        ip_total_len = 20 + len(transport)
        ip_hdr = struct.pack("!BBHHHBBH4s4s",
                             0x45,           # version=4, IHL=5
                             0x00,           # DSCP/ECN
                             ip_total_len,   # total length
                             random.randint(0, 65535),  # identification
                             # DF deliberately CLEAR. A SIP INVITE carrying a full
                             # MMTEL SDP offer is ~1.4-1.9 kB; wrapped in inner
                             # IP/UDP (28 B) + GTP-U + PDU Session Container
                             # (16 B) it exceeds the 1500 B path MTU. With DF set
                             # the UPF cannot fragment and answers ICMP type 3
                             # code 4 ("Fragmentation Needed"), so the INVITE
                             # never reaches the P-CSCF and the call fails with no
                             # SIP response at all. Clearing DF lets the UPF
                             # fragment toward the P-CSCF, whose kernel reassembles
                             # before Kamailio ever sees the datagram.
                             0x0000,         # flags=0, fragment offset=0
                             64,             # TTL
                             proto,          # 17 = UDP, 6 = TCP
                             0,              # checksum, patched below
                             socket.inet_aton(self.ue_ims_ip),
                             socket.inet_aton(dst_ip))

        checksum = self._ip_checksum(ip_hdr)
        return ip_hdr[:10] + struct.pack("!H", checksum) + ip_hdr[12:] + transport

    def _send_gtpu(self, inner_packet: bytes, dst_ip: str, dst_port: int,
                   proto_name: str = "SIP", quiet: bool = False) -> int:
        """Encapsulate an inner IPv4 packet in GTP-U and hand it to the UPF.

        For 5G/NR the UPF requires the TS 38.415 PDU Session Container
        extension header carrying the QFI on every uplink G-PDU; without it
        Open5GS parses QFI=0 and drops the packet as "[DROP] Off-filter
        G-PDU ... QFI:0". When a QFI is known, set the E flag and append the
        4-byte optional field (seq, npdu, next-type=0x85) + 4-byte container.

        ``quiet`` keeps bare TCP acknowledgements out of the INFO log, where
        they would bury the SIP flow.
        """
        if self.qfi is not None:
            opt = struct.pack("!HBB",
                              0x0000,   # sequence number (unused)
                              0x00,     # N-PDU number (unused)
                              0x85)     # next extension header = PDU Session Container
            psc = struct.pack("!BBBB",
                              0x01,                    # container length (4-octet units)
                              0x10,                    # PDU Type = UL PDU SESSION INFORMATION
                              int(self.qfi) & 0x3F,    # QFI (6 bits)
                              0x00)                    # no further extension header
            gtpu_hdr = struct.pack("!BBHI",
                                   0x34,         # version=1, PT=1, E=1, S=0, PN=0
                                   0xFF,         # G-PDU
                                   len(opt) + len(psc) + len(inner_packet),
                                   self.teid)
            gtpu_packet = gtpu_hdr + opt + psc + inner_packet
        else:
            gtpu_hdr = struct.pack("!BBHI",
                                   0x30,         # version=1, PT=1, E=0, S=0, PN=0
                                   0xFF,         # G-PDU
                                   len(inner_packet),
                                   self.teid)
            gtpu_packet = gtpu_hdr + inner_packet

        # Send via UDP to UPF
        sent = self.send_sock.sendto(gtpu_packet, (self.upf_ip, self.upf_port))
        log = logger.debug if quiet else logger.info
        log(f"GTP-U sent: {proto_name} -> {dst_ip}:{dst_port}, TEID=0x{self.teid:08x}, "
            f"QFI={self.qfi}, inner_len={len(inner_packet)}, total={len(gtpu_packet)}B")
        return sent

    # ------------------------------------------------------------------
    # SIP over TCP
    # ------------------------------------------------------------------

    def _tcp_checksum(self, src_ip: str, dst_ip: str, segment: bytes) -> int:
        """IPv4 TCP checksum over the pseudo-header plus the segment.

        Unlike the IPv4 UDP checksum, which is optional and is left at 0 above,
        the TCP checksum is mandatory - a zero here makes the peer's kernel
        silently drop every segment and the connection never establishes.
        """
        pseudo = (socket.inet_aton(src_ip) + socket.inet_aton(dst_ip)
                  + struct.pack("!BBH", 0, 6, len(segment)))
        blob = pseudo + segment
        if len(blob) % 2:
            blob += b"\x00"
        total = sum(struct.unpack("!H", blob[i:i + 2])[0]
                    for i in range(0, len(blob), 2))
        while total >> 16:
            total = (total & 0xFFFF) + (total >> 16)
        return (~total) & 0xFFFF

    def _tcp_send_segment(self, conn: Dict[str, Any], flags: int,
                          payload: bytes = b"", options: bytes = b"",
                          quiet: bool = False) -> None:
        """Emit one TCP segment toward the peer, tunnelled in GTP-U.

        Called with ``self._tcp_lock`` held; it advances the send sequence by
        the payload length plus one for SYN/FIN, which each consume a number.
        """
        data_off = (5 + len(options) // 4) << 4
        header = struct.pack("!HHIIBBHHH",
                             self.sip_src_port,
                             conn["peer_port"],
                             conn["snd_nxt"],
                             conn["rcv_nxt"],
                             data_off,
                             flags,
                             self.TCP_WINDOW,
                             0,      # checksum, patched below
                             0)      # urgent pointer
        segment = header + options + payload
        chk = self._tcp_checksum(self.ue_ims_ip, conn["peer_ip"], segment)
        segment = segment[:16] + struct.pack("!H", chk) + segment[18:]

        inner = self._build_inner_ip(6, segment, conn["peer_ip"])
        self._send_gtpu(inner, conn["peer_ip"], conn["peer_port"],
                        "TCP", quiet=quiet or not payload)
        conn["snd_nxt"] = (conn["snd_nxt"] + len(payload)
                           + (1 if flags & (self.TCP_SYN | self.TCP_FIN) else 0)
                           ) & 0xFFFFFFFF
        conn["snd_una"] = conn["snd_nxt"]

    def _tcp_send_appdata(self, key: tuple, data: bytes) -> bool:
        """Send SIP bytes over an established connection, segmented to the MSS.

        Returns False when the peer has already gone away, so the caller can
        say so in the log instead of silently dropping a 180 Ringing.
        """
        with self._tcp_lock:
            conn = self._tcp_conns.get(key)
            if not conn or conn["state"] == "CLOSED":
                logger.warning(f"SIP/TCP: cannot send {len(data)}B - connection "
                               f"{key[0]}:{key[1]} is gone")
                return False
            for i in range(0, len(data), self.TCP_MSS):
                self._tcp_send_segment(conn, self.TCP_PSH | self.TCP_ACK,
                                       data[i:i + self.TCP_MSS])
            return True

    def _tcp_split_messages(self, conn: Dict[str, Any]) -> List[bytes]:
        """Cut the complete SIP messages out of a TCP receive buffer.

        RFC 3261 7.4.1: over a stream transport the message boundary is the
        Content-Length header, not the blank line. The ~2 kB terminating INVITE
        arrives split across two MSS-sized segments, so it has to be
        reassembled here before it can be parsed.
        """
        ready: List[bytes] = []
        buf = conn["rx"]
        while True:
            sep = buf.find(b"\r\n\r\n")
            if sep < 0:
                break
            head = buf[:sep].decode("utf-8", errors="replace")
            m = re.search(r"(?im)^content-length\s*:\s*(\d+)", head)
            clen = int(m.group(1)) if m else 0
            total = sep + 4 + clen
            if len(buf) < total:
                break
            ready.append(buf[:total])
            buf = buf[total:]
        conn["rx"] = buf
        return ready

    def _handle_tcp_segment(self, inner: bytes, src_ip: str,
                            tcp_offset: int) -> None:
        """Drive the UE side of a SIP-over-TCP connection.

        The UE is always the passive endpoint here: the P-CSCF connects to
        us, never the other way round. Sequence numbers are tracked just
        enough to acknowledge in order and to reassemble a message that spans
        segments - no retransmission timer, no congestion control, since the
        tunnel never loses or reorders.
        """
        if len(inner) < tcp_offset + 20:
            return
        seg = inner[tcp_offset:]
        src_port, dst_port = struct.unpack("!HH", seg[0:4])
        seq, ack = struct.unpack("!II", seg[4:12])
        data_off = ((seg[12] >> 4) & 0xF) * 4
        flags = seg[13]
        payload = seg[data_off:] if len(seg) > data_off else b""

        key = (src_ip, src_port, dst_port)
        pending: List[bytes] = []

        with self._tcp_lock:
            conn = self._tcp_conns.get(key)

            if flags & self.TCP_RST:
                if conn:
                    logger.info(f"SIP/TCP: {src_ip}:{src_port} reset the connection")
                    conn["state"] = "CLOSED"
                    self._tcp_conns.pop(key, None)
                return

            if conn is None:
                if not (flags & self.TCP_SYN):
                    # A segment for a connection we have no state for (peer
                    # restarted, or we did). Reset it so the P-CSCF fails fast
                    # rather than waiting out its 10 s TCP_USER_TIMEOUT.
                    logger.warning(f"SIP/TCP: stray segment flags=0x{flags:02x} from "
                                   f"{src_ip}:{src_port} - resetting")
                    ghost = {"peer_ip": src_ip, "peer_port": src_port,
                             "rcv_nxt": seq, "snd_nxt": ack, "state": "CLOSED"}
                    self._tcp_send_segment(ghost, self.TCP_RST | self.TCP_ACK)
                    return
                conn = {
                    "peer_ip": src_ip,
                    "peer_port": src_port,
                    "our_port": dst_port,
                    "rcv_nxt": (seq + 1) & 0xFFFFFFFF,
                    "snd_nxt": random.randint(1000000, 4000000000),
                    "snd_una": 0,
                    "state": "SYN_RCVD",
                    "rx": b"",
                }
                self._tcp_conns[key] = conn
                self.tcp_connections += 1
                logger.info(f"SIP/TCP: connection {src_ip}:{src_port} -> "
                            f"{self.ue_ims_ip}:{dst_port} (SYN seq={seq})")
                # Advertise our MSS so the peer's segments stay small enough to
                # fit inside one GTP-U PDU.
                self._tcp_send_segment(conn, self.TCP_SYN | self.TCP_ACK,
                                       options=struct.pack("!BBH", 2, 4,
                                                           self.TCP_MSS))
                return

            if (flags & self.TCP_ACK) and conn["state"] == "SYN_RCVD":
                conn["state"] = "ESTABLISHED"
                logger.info(f"SIP/TCP: connection {src_ip}:{src_port} ESTABLISHED")

            if payload:
                if seq == conn["rcv_nxt"]:
                    conn["rcv_nxt"] = (seq + len(payload)) & 0xFFFFFFFF
                    conn["rx"] += payload
                    self._tcp_send_segment(conn, self.TCP_ACK, quiet=True)
                    pending = self._tcp_split_messages(conn)
                elif seq < conn["rcv_nxt"]:
                    # Already-acknowledged data arriving again. Acknowledge it
                    # once more so the peer stops retrying, but do not deliver
                    # the SIP message a second time.
                    logger.debug(f"SIP/TCP: duplicate segment seq={seq} "
                                 f"(rcv_nxt={conn['rcv_nxt']}) - re-ACKing")
                    self._tcp_send_segment(conn, self.TCP_ACK, quiet=True)
                else:
                    logger.warning(f"SIP/TCP: sequence gap seq={seq} > "
                                   f"rcv_nxt={conn['rcv_nxt']} - re-ACKing")
                    self._tcp_send_segment(conn, self.TCP_ACK, quiet=True)

            if flags & self.TCP_FIN:
                conn["rcv_nxt"] = (conn["rcv_nxt"] + 1) & 0xFFFFFFFF
                self._tcp_send_segment(conn, self.TCP_FIN | self.TCP_ACK)
                conn["state"] = "CLOSED"
                self._tcp_conns.pop(key, None)
                logger.info(f"SIP/TCP: {src_ip}:{src_port} closed the connection")

        # Dispatch outside the lock: answering an INVITE sends several
        # responses, each of which needs the lock again.
        for msg in pending:
            if msg[:7] == b"SIP/2.0":
                # A response - e.g. the 183/200 OK to our own MO INVITE, which
                # the P-CSCF also relays over TCP once rtpengine has grown it
                # past its udp_mtu. It belongs to whoever is waiting on the
                # response queue, exactly as on the UDP path.
                logger.debug(f"SIP/TCP recv: response, len={len(msg)}")
                self._resp_queue.put(msg)
            else:
                self._handle_inbound_request(msg, src_ip, src_port, tcp_key=key)

    def wait_response(self, timeout: float = 8.0,
                      final_only: bool = True,
                      call_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Wait for a SIP response from the GTP-U tunnel.

        Provisional ``1xx`` responses (e.g. ``100 Trying``) are skipped by
        default so the caller receives the *final* response (2xx-6xx). A UAC
        must not treat a 1xx as the answer: the P-CSCF replies ``100 Trying``
        immediately while the real ``401``/``200`` comes back later from the
        S-CSCF. Responses are consumed from a FIFO queue so multiple or
        out-of-order replies are handled without races. Pass ``final_only=False``
        to also return provisional responses (e.g. an INVITE ``180 Ringing``).

        Pass ``call_id`` to correlate: the tunnel carries several concurrent
        transactions, and a late reply belonging to an *earlier* one must not be
        mistaken for the answer to the request just sent. Responses for any
        other dialog are dropped.
        """
        deadline = time.time() + timeout
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                return None
            try:
                data = self._resp_queue.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                continue
            resp = parse_sip_response(data)
            status = resp.get("status_code", 0)

            if call_id:
                resp_cid = _hdr(resp.get("headers", {}), "Call-ID").strip()
                if resp_cid and resp_cid != call_id:
                    logger.debug(f"  (dropping SIP {status} for unrelated "
                                 f"Call-ID '{resp_cid}' != '{call_id}')")
                    continue

            if status == 0:
                # Not a SIP status line at all - a stray request or a malformed
                # datagram. Never hand this to the caller as an answer.
                logger.debug("  (dropping SIP datagram with no status line)")
                continue

            if final_only and 100 <= status < 200:
                logger.debug(f"  (skipping provisional SIP {status} "
                             f"{resp.get('reason', '')})")
                continue
            return resp

    # ------------------------------------------------------------------
    # Terminating side: answer requests the network delivers to this UE
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_sip_request(data: bytes) -> Dict[str, Any]:
        """Parse an inbound SIP request, preserving the raw header lines.

        The raw lines matter because a terminating request has accumulated one
        ``Via`` per proxy it traversed (UE <- P-CSCF <- S-CSCF <- I-CSCF) and the
        response must echo all of them, in order. A dict keyed by header name
        would collapse them into one and break the return path.
        """
        req = {"method": "", "ruri": "", "headers": {}, "raw_lines": [], "body": ""}
        try:
            text = data.decode("utf-8", errors="replace")
            parts = text.split("\r\n\r\n", 1)
            if len(parts) > 1:
                req["body"] = parts[1]
            lines = parts[0].split("\r\n")
            if lines:
                tokens = lines[0].split(" ")
                req["method"] = tokens[0]
                if len(tokens) > 1:
                    req["ruri"] = tokens[1]
            for line in lines[1:]:
                req["raw_lines"].append(line)
                if ":" in line:
                    key, _, value = line.partition(":")
                    req["headers"][key.strip()] = value.strip()
        except Exception as e:
            logger.debug(f"Failed to parse inbound SIP request: {e}")
        return req

    def _reply(self, req: Dict[str, Any], status: int, reason: str,
               dst_ip: str, dst_port: int,
               extra_headers: str = "", body: str = "",
               to_tag: str = None, tcp_key: tuple = None) -> None:
        """Build and send a SIP response to an inbound request.

        ``tcp_key`` names the transport the request arrived on. It cannot be
        inferred from ``dst_ip``/``dst_port`` - the P-CSCF uses port 5060 for
        both UDP and TCP, so that pair identifies either. RFC 3261 18.2.2
        requires the response to go back over the same connection the request
        came in on, otherwise the peer's transaction never sees it.
        """
        headers = req["headers"]
        # Via is always echoed back in the order received (RFC 3261 8.2.6.2).
        # Record-Route belongs only in a response to a dialog-establishing
        # request; copying it into the 200 OK for a BYE or PRACK is meaningless
        # and some proxies warn about it.
        keep_rr = req["method"] in ("INVITE", "SUBSCRIBE", "REFER")
        echoed = "".join(
            f"{ln}\r\n" for ln in req["raw_lines"]
            if ln.lower().startswith(("via:", "v:"))
            or (keep_rr and ln.lower().startswith("record-route:"))
        )

        to_hdr = _hdr(headers, "To")
        if to_tag and "tag=" not in to_hdr:
            to_hdr = f"{to_hdr};tag={to_tag}" if to_hdr else f"tag={to_tag}"

        body_bytes = body.encode()
        contact = ""
        # RFC 3261 12.1.1/20.16: a Contact in a response is only meaningful for
        # a dialog-establishing request. Answering the SMSC's MT RP-ACK MESSAGE,
        # or an in-dialog PRACK/UPDATE/BYE, with a Contact would advertise a
        # dialog target where none exists.
        if (180 <= status < 300
                and req["method"] in ("INVITE", "SUBSCRIBE", "REFER")):
            # RFC 3261 19.1.1: a Contact naming a stream transport must say so,
            # otherwise the network derives the transport from the request URI
            # and routes the ACK/BYE for this dialog back over UDP - to a
            # socket that does not exist.
            transport = ";transport=tcp" if tcp_key is not None else ""
            contact = (f"Contact: <sip:{self.ans_contact_uuid}@{self.ue_ims_ip}:"
                       f"{self.sip_src_port}{transport}>\r\n")

        msg = (
            f"SIP/2.0 {status} {reason}\r\n"
            f"{echoed}"
            f"From: {_hdr(headers, 'From')}\r\n"
            f"To: {to_hdr}\r\n"
            f"Call-ID: {_hdr(headers, 'Call-ID')}\r\n"
            f"CSeq: {_hdr(headers, 'CSeq')}\r\n"
            f"{contact}"
            f"{extra_headers}"
            f"Content-Length: {len(body_bytes)}\r\n"
            f"\r\n"
            f"{body}"
        )
        if tcp_key is not None:
            self._tcp_send_appdata(tcp_key, msg.encode())
        else:
            self.send_sip(msg, dst_ip, dst_port)

    def _build_sdp_answer(self, offer: str,
                          qos_local: str = "sendrecv",
                          qos_remote: str = "none") -> str:
        """Build an SDP answer for a received offer.

        Selects one offered payload type - preferring AMR-WB, the VoNR wideband
        codec - plus the matching-rate telephone-event payload, and echoes the
        offerer's fmtp so the AMR mode-set stays consistent.
        """
        pts, rtpmap, fmtp_lines = [], {}, {}
        for line in offer.splitlines():
            line = line.strip()
            if line.startswith("m=audio"):
                pts = line.split()[3:]
            elif line.startswith("a=rtpmap:"):
                pt, _, enc = line[len("a=rtpmap:"):].partition(" ")
                rtpmap[pt] = enc.strip()
            elif line.startswith("a=fmtp:"):
                pt = line[len("a=fmtp:"):].split(" ", 1)[0]
                fmtp_lines[pt] = line

        chosen = None
        for preferred in ("AMR-WB", "AMR"):
            for pt in pts:
                if rtpmap.get(pt, "").upper().startswith(preferred):
                    chosen = pt
                    break
            if chosen:
                break
        if chosen is None and pts:
            chosen = pts[0]
        if chosen is None:
            return ""

        wideband = rtpmap.get(chosen, "").upper().startswith("AMR-WB")
        clock = "16000" if wideband else "8000"
        dtmf = next((pt for pt in pts
                     if rtpmap.get(pt, "").startswith(f"telephone-event/{clock}")), None)

        pt_list = " ".join(pt for pt in (chosen, dtmf) if pt)
        attrs = f"a=rtpmap:{chosen} {rtpmap[chosen]}\r\n"
        if chosen in fmtp_lines:
            attrs += f"{fmtp_lines[chosen]}\r\n"
        if dtmf and dtmf in rtpmap:
            attrs += f"a=rtpmap:{dtmf} {rtpmap[dtmf]}\r\n"

        self.ans_sess_ver += 1
        return (
            f"v=0\r\n"
            f"o=- {self.ans_sess_id} {self.ans_sess_ver} IN IP4 {self.ue_ims_ip}\r\n"
            f"s=-\r\n"
            f"c=IN IP4 {self.ue_ims_ip}\r\n"
            f"b=AS:41\r\n"
            f"b=RS:600\r\n"
            f"b=RR:2000\r\n"
            f"t=0 0\r\n"
            f"m=audio {self.ans_rtp_port} RTP/AVP {pt_list}\r\n"
            f"{attrs}"
            f"a=curr:qos local {qos_local}\r\n"
            f"a=curr:qos remote {qos_remote}\r\n"
            f"a=des:qos mandatory local sendrecv\r\n"
            f"a=des:qos optional remote sendrecv\r\n"
            f"a=ptime:20\r\n"
            f"a=maxptime:240\r\n"
            f"a=sendrecv\r\n"
        )

    def _handle_inbound_request(self, data: bytes, src_ip: str, src_port: int,
                                tcp_key: tuple = None) -> None:
        """Dispatch an inbound SIP request and answer it.

        Called from the receive thread, so it must not block for long: alerting
        and answering an INVITE are handed to a worker thread. ``tcp_key`` is
        set when the request reached us over SIP/TCP and is passed on so every
        response uses the same transport.
        """
        req = self._parse_sip_request(data)
        method = req["method"]
        call_id = _hdr(req["headers"], "Call-ID")
        self.inbound_requests.append((method, call_id))
        transport = "TCP" if tcp_key is not None else "UDP"
        logger.info(f"GTP-U recv: inbound SIP/{transport} {method} from "
                    f"{src_ip}:{src_port} (Call-ID={call_id})")

        try:
            if method == "MESSAGE":
                # The SMSC delivers the RP-ACK (delivery report) for our MO SMS
                # as a SIP MESSAGE. Terminating it with 200 OK is mandatory:
                # with no reply the S-CSCF and P-CSCF retransmit on their own
                # timers and finally give up with 408 Request Timeout, which
                # floods the capture and can be mistaken for an SMS failure.
                self._reply(req, 200, "OK", src_ip, src_port, tcp_key=tcp_key)
                logger.info("  -> 200 OK for inbound MESSAGE (RP-ACK accepted)")

            elif method == "INVITE":
                self._answer_inbound_invite(req, src_ip, src_port, tcp_key)

            elif method in ("PRACK", "UPDATE", "BYE", "ACK", "CANCEL", "OPTIONS",
                            "NOTIFY", "INFO"):
                self._handle_dialog_request(req, method, src_ip, src_port, tcp_key)

            else:
                logger.debug(f"  (no terminating handler for {method})")
        except Exception as e:
            logger.warning(f"  error handling inbound {method}: {e}")

    def _answer_inbound_invite(self, req: Dict[str, Any],
                               src_ip: str, src_port: int,
                               tcp_key: tuple = None) -> None:
        """Answer a terminating MMTEL INVITE: 100 -> 183(+answer) -> 180 -> 200.

        The deployed core contains no application server, iFC or voicemail that
        would pick a call up, so without this the originating INVITE can only
        ever end in a 4xx/408 and the MMTEL flow - reliable provisional, PRACK,
        QoS UPDATE, alerting, answer, ACK - never gets exercised end to end.
        """
        headers = req["headers"]
        self.ans_call_id = _hdr(headers, "Call-ID")
        self.ans_to_tag = _gen_tag()
        with self._ans_lock:
            self.ans_alerted = False
            self.ans_final_sent = False
            self.ans_confirmed = False
            self.ans_cancelled = False

        offer = req["body"]
        # Learn where to send media before answering. rtpengine has already
        # rewritten the offer's c=/m= to its own address, so this is the relay
        # we must send to, not the originator's private UE IP.
        self.ans_remote_media = parse_sdp_media(offer)
        answer = self._build_sdp_answer(offer)
        if not answer:
            logger.warning("  -> 488 Not Acceptable Here: no supported audio codec "
                           "in the offer")
            self._reply(req, 488, "Not Acceptable Here", src_ip, src_port,
                        to_tag=self.ans_to_tag, tcp_key=tcp_key)
            return

        logger.info(f"  Terminating INVITE from {_hdr(headers, 'From')}")
        logger.info(f"  -> answering on {self.ue_ims_ip}:{self.sip_src_port}, "
                    f"RTP port {self.ans_rtp_port}")

        allow = "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,MESSAGE,OPTIONS\r\n"
        # 100 Trying carries no to-tag: it does not create a dialog.
        self._reply(req, 100, "Trying", src_ip, src_port, tcp_key=tcp_key)
        # 183 Session Progress with the SDP answer, made reliable so the
        # originator PRACKs it - that is what a real VoNR UE does and what the
        # QoS precondition declared in the offer expects.
        self._reply(req, 183, "Session Progress", src_ip, src_port,
                    to_tag=self.ans_to_tag,
                    extra_headers=(f"Require: 100rel\r\n"
                                   f"RSeq: 1\r\n"
                                   f"{allow}"
                                   f"Content-Type: application/sdp\r\n"),
                    body=answer, tcp_key=tcp_key)
        logger.info("  -> 183 Session Progress (SDP answer, Require: 100rel)")

        threading.Thread(target=self._terminating_alert_flow,
                         args=(req, src_ip, src_port, allow, tcp_key),
                         daemon=True).start()

    def _terminating_alert_flow(self, req: Dict[str, Any], src_ip: str,
                                src_port: int, allow: str,
                                tcp_key: tuple = None) -> None:
        """Alert, then answer, the terminating INVITE.

        Runs in its own thread so the receive thread stays free to answer the
        PRACK and UPDATE the originator sends while this dialog is still in the
        early state.
        """
        time.sleep(0.6)
        with self._ans_lock:
            if self.ans_cancelled or self.ans_alerted or self.ans_final_sent:
                return
            self.ans_alerted = True
        self._reply(req, 180, "Ringing", src_ip, src_port,
                    to_tag=self.ans_to_tag, extra_headers=allow, tcp_key=tcp_key)
        logger.info("  -> 180 Ringing (callee alerting)")

        time.sleep(1.0)
        with self._ans_lock:
            if self.ans_cancelled or self.ans_final_sent:
                return
            self.ans_final_sent = True
            self.ans_answered_once = True
        final_answer = self._build_sdp_answer(req["body"], qos_local="sendrecv",
                                              qos_remote="sendrecv")
        self._reply(req, 200, "OK", src_ip, src_port,
                    to_tag=self.ans_to_tag,
                    extra_headers=(f"{allow}"
                                   f"Content-Type: application/sdp\r\n"),
                    body=final_answer, tcp_key=tcp_key)
        logger.info("  -> 200 OK (callee answered, SDP answer sent)")

    def _handle_dialog_request(self, req: Dict[str, Any], method: str,
                               src_ip: str, src_port: int,
                               tcp_key: tuple = None) -> None:
        """Answer the in-dialog requests of a terminating INVITE dialog."""
        allow = "Allow: INVITE,ACK,CANCEL,BYE,UPDATE,PRACK,MESSAGE,OPTIONS\r\n"

        if method == "ACK":
            with self._ans_lock:
                self.ans_confirmed = True
                self.ans_confirmed_once = True
            logger.info("  <- ACK: terminating VoNR dialog CONFIRMED (call established)")
            # Media may only flow once the dialog is confirmed: sending RTP
            # before the ACK would put packets on the wire for a session the
            # originator has not accepted yet.
            self.start_media(self.ans_rtp_port, self.ans_remote_media,
                             leg="terminating")
            return

        if method == "PRACK":
            self._reply(req, 200, "OK", src_ip, src_port, to_tag=self.ans_to_tag,
                        tcp_key=tcp_key)
            logger.info("  -> 200 OK for PRACK")
            return

        if method == "UPDATE":
            # The originator re-offers once its own resource reservation is
            # done; answer with both sides now reserved.
            answer = self._build_sdp_answer(req["body"], qos_local="sendrecv",
                                            qos_remote="sendrecv")
            self._reply(req, 200, "OK", src_ip, src_port, to_tag=self.ans_to_tag,
                        extra_headers=(f"{allow}"
                                       f"Content-Type: application/sdp\r\n"),
                        body=answer, tcp_key=tcp_key)
            logger.info("  -> 200 OK for UPDATE (qos local/remote sendrecv)")
            return

        if method == "BYE":
            with self._ans_lock:
                self.ans_confirmed = False
                self.ans_final_sent = False
                self.ans_closed_by_bye = True
            # Stop media before replying, so the 200 OK is the last thing this
            # dialog puts on the wire and no RTP outlives the session.
            self.stop_media(self.ans_rtp_port)
            self._reply(req, 200, "OK", src_ip, src_port, to_tag=self.ans_to_tag,
                        tcp_key=tcp_key)
            logger.info("  -> 200 OK for BYE: terminating dialog closed")
            return

        if method == "CANCEL":
            with self._ans_lock:
                self.ans_cancelled = True
                self.ans_cancelled_once = True
            self._reply(req, 200, "OK", src_ip, src_port, to_tag=self.ans_to_tag,
                        tcp_key=tcp_key)
            logger.info("  -> 200 OK for CANCEL: call abandoned by originator")
            return

        # OPTIONS / NOTIFY / INFO: a bare 200 OK keeps the network from
        # retransmitting; none of them are dialog-forming here.
        self._reply(req, 200, "OK", src_ip, src_port,
                    to_tag=self.ans_to_tag if method == "INFO" else None,
                    extra_headers=allow, tcp_key=tcp_key)
        logger.info(f"  -> 200 OK for {method}")

    @staticmethod
    def _ip_checksum(header: bytes) -> int:
        """Compute IP header checksum."""
        if len(header) % 2:
            header += b'\x00'
        s = 0
        for i in range(0, len(header), 2):
            w = (header[i] << 8) + header[i + 1]
            s += w
        while s >> 16:
            s = (s & 0xFFFF) + (s >> 16)
        return ~s & 0xFFFF

    def start_media(self, local_port: int, remote: Optional[Dict[str, Any]],
                    leg: str = "") -> bool:
        """Begin sending comfort-noise RTP toward a negotiated remote endpoint.

        ``remote`` comes from parse_sdp_media() on the SDP the far end sent.
        Returns False when there is nothing to send to, so callers can report
        that honestly instead of pretending media is flowing.
        """
        if not remote:
            logger.info(f"  No remote media endpoint for the {leg or 'call'} leg "
                        f"- SDP had no usable m=audio, so no RTP is sent")
            return False
        if any(s.local_port == int(local_port) for s in self._rtp_streams):
            return True          # this leg is already sending
        stream = _RtpStream(self, local_port, remote)
        self._rtp_streams.append(stream)
        stream.start()
        logger.info(f"  RTP started ({leg or 'media'} leg): "
                    f"{self.ue_ims_ip}:{local_port} -> "
                    f"{remote['addr']}:{remote['port']}, PT={remote['pt']} "
                    f"({remote['encoding']}), ptime={stream.ptime_ms}ms, "
                    f"{int(stream.clock * stream.ptime_ms / 1000)} samples/pkt, "
                    f"SSRC=0x{stream.ssrc:08x}")
        return True

    def stop_media(self, local_port: Optional[int] = None) -> int:
        """Stop one leg's media, or every leg when ``local_port`` is None.

        Returns the number of RTP packets the stopped stream(s) sent.
        """
        victims = ([s for s in self._rtp_streams
                    if local_port is None or s.local_port == int(local_port)])
        total = 0
        for stream in victims:
            total += stream.stop()
            self._rtp_streams.remove(stream)
            logger.info(f"  RTP stopped (local port {stream.local_port}): "
                        f"{stream.sent} packet(s) sent")
        return total

    def close(self):
        """Close tunnel sockets."""
        self._running = False
        # Stop media before the sockets go: a sender racing close() would raise
        # on a dead socket and log it as an RTP failure.
        if self._rtp_streams:
            self.stop_media()
        try:
            self.send_sock.close()
        except Exception:
            pass
        try:
            self.recv_sock.close()
        except Exception:
            pass
        logger.info("GTP-U tunnel closed")


# ---------------------------------------------------------------------------
# VoNR Session Runner
# ---------------------------------------------------------------------------

class VoNRSessionRunner:
    """
    Manages the complete VoNR session establishment flow.

    1. Creates gNB + UE, performs 5G registration with IMS PDU session
    2. Opens GTP-U tunnel to UPF using IMS PDU session parameters
    3. Performs SIP REGISTER with P-CSCF (with IMS AKA authentication)
    4. Optionally initiates a VoNR call (SIP INVITE)
    """

    session_name = "VoNR"
    access_name = "5G"
    tunnel_endpoint_name = "UPF"
    tunnel_endpoint_source = "NGAP"

    def __init__(self,
                 mcc: str = "460",
                 mnc: str = "09",
                 imsi: str = None,
                 ki: str = "12341234123412341234123412340000",
                 opc: str = "71a121bb69baf3c0cc53fb5038a0131f",
                 gnb_address: str = "192.168.55.9",
                 amf_address: str = "192.168.55.53",
                 pcscf_ip: str = "172.22.0.21",
                 pcscf_port: int = 5060,
                 ims_domain: str = None,
                 caller_phone: str = "13012345679",
                 callee_phone: str = "13012345678",
                 smsc_number: str = "",
                 tac: str = "000001",
                 gnb_nr_cell_id: int = 1,
                 slices: dict = None,
                 imei: str = "86196306-248724-0",
                 log_level: str = "INFO"):
        """
        Args:
            mcc/mnc: PLMN identity
            imsi: Full 15-digit IMSI (MCC + MNC + MSIN); defaults to the PLMN's first IMSI
            ki/opc: Subscriber credentials (hex)
            gnb_address: gNodeB IP (for NGAP SCTP + GTP-U downlink)
            amf_address: AMF IP for NGAP
            pcscf_ip: P-CSCF SIP address
            pcscf_port: P-CSCF SIP port
            ims_domain: IMS home domain (auto-derived if None)
            caller_phone: Caller phone number (for INVITE From)
            callee_phone: Callee phone number (for INVITE To)
            tac: Tracking Area Code
            gnb_nr_cell_id: NR Cell ID
            slices: Slice config dict
            imei: IMEI for SIP Contact
        """
        self.mcc = mcc
        self.mnc = mnc
        # Full 15-digit IMSI (MCC + MNC + MSIN). Derive the default from the
        # PLMN when the caller omits it, and validate any IMSI supplied so a
        # --plmn/--imsi mismatch fails here instead of at authentication time.
        from coresimrunner.integration.integrated_messages import (
            default_imsi, validate_imsi,
        )
        self.imsi = (
            validate_imsi(imsi, mcc + mnc) if imsi else default_imsi(mcc + mnc)
        )
        self.ki = ki
        self.opc = opc
        self.gnb_address = gnb_address
        self.amf_address = amf_address
        self.pcscf_ip = pcscf_ip
        self.pcscf_port = pcscf_port
        self.ims_domain = ims_domain or f"ims.mnc{mnc.zfill(3)}.mcc{mcc}.3gppnetwork.org"
        self.caller_phone = caller_phone
        self.callee_phone = callee_phone
        self.smsc_number = smsc_number
        self.tac = tac
        self.gnb_nr_cell_id = gnb_nr_cell_id
        self.slices = slices or {"SST": 1}
        self.imei = imei
        self.log_level = log_level

        # Will be filled after PDU session establishment
        self.ims_ipv4 = None
        self.ims_teid = None
        self.ims_upf_ip = None

        # SIP session state
        self.sip_call_id = None
        self.sip_from_tag = None
        self.call_dialog = None
        self.sip_cseq = random.randint(800000000, 999999999)
        self.sip_contact_uuid = _gen_contact_uuid()
        self.registered = False

        # GTP-U tunnel
        self.tunnel: Optional[GtpUTunnel] = None

    # ------------------------------------------------------------------
    # Phase 1: 5G Registration + PDU Sessions
    # ------------------------------------------------------------------

    def establish_pdu_sessions(self, wait_timeout: float = 30.0) -> bool:
        """
        Perform 5G registration and establish internet + ims PDU sessions.

        Uses the existing IntegratedGNB infrastructure with enable_ims=True.
        """
        from coresimrunner.integration.integrated_gnb import IntegratedGNB

        logger.info(f"Phase 1: 5G Registration + IMS PDU session establishment")
        logger.info(f"  IMSI: {self.imsi}, PLMN: {self.mcc}{self.mnc}")
        logger.info(f"  gNB: {self.gnb_address}, AMF: {self.amf_address}")

        try:
            gnb = IntegratedGNB(
                mcc=self.mcc,
                mnc=self.mnc,
                slices=self.slices,
                gnb_address=self.gnb_address,
                amf_address=self.amf_address,
                tac=self.tac,
                gnb_nr_cell_id=self.gnb_nr_cell_id,
                gnb_name="CoreSim-VoNR-gNB",
                start_imsi=self.imsi,
                number_of_ues=1,
                ki=self.ki,
                opc=self.opc,
                dnn="internet",
                enable_ims=True,
                logging_level=self.log_level,
            )
            gnb.run()

            # Wait for IMS PDU session to complete
            ue = gnb.ues[0]
            start = time.time()
            while time.time() - start < wait_timeout:
                if (ue.dnn2_ims_connected and ue.dnn2_ipv4
                        and getattr(ue, "dnn2_upf_ip", None)
                        and getattr(ue, "dnn2_gtp_teid", None)):
                    break
                time.sleep(0.5)

            if not ue.dnn2_ims_connected:
                logger.error("IMS PDU session not established within timeout")
                gnb.close()
                return False
            if not getattr(ue, "dnn2_upf_ip", None):
                logger.error(
                    "IMS PDU session is active but NGAP did not provide the "
                    "IMS UPF N3 address; refusing to use a static fallback"
                )
                gnb.close()
                return False
            if not getattr(ue, "dnn2_gtp_teid", None):
                logger.error(
                    "IMS PDU session is active but NGAP did not provide the "
                    "IMS UPF TEID"
                )
                gnb.close()
                return False

            # Extract IMS session parameters. The endpoint below is exactly the
            # one carried in the NGAP PDUSessionResourceSetupRequestTransfer.
            self.ims_ipv4 = ue.dnn2_ipv4
            self.ims_teid = ue.dnn2_gtp_teid
            # QFI of the IMS default QoS flow (parsed from the NGAP
            # QosFlowSetupRequestList). It must be carried in the uplink GTP-U
            # PDU Session Container, else the UPF drops the G-PDU as
            # "Off-filter". Fall back to 1 (5G default flow) if not reported.
            _qfi = getattr(ue, "dnn2_ims_qos", None)
            self.ims_qfi = int(_qfi) if _qfi else 1
            self.ims_upf_ip = ue.dnn2_upf_ip

            logger.info(f"  IMS PDU session established:")
            logger.info(f"    IMS IPv4: {self.ims_ipv4}")
            logger.info(f"    IMS TEID: 0x{int(self.ims_teid, 16):08x}")
            logger.info(f"    IMS QFI:  {self.ims_qfi}")
            logger.info(f"    UPF IP:   {self.ims_upf_ip} (learned from NGAP)")
            logger.info(f"    Internet IPv4: {ue.dnn_ipv4}")

            # Keep gNB alive (don't close - we need the sessions)
            self._gnb = gnb
            return True

        except Exception as e:
            logger.error(f"Failed to establish PDU sessions: {e}")
            import traceback
            traceback.print_exc()
            try:
                gnb.close()
            except Exception:
                pass
            return False

    # ------------------------------------------------------------------
    # Phase 2: SIP REGISTER through GTP-U
    # ------------------------------------------------------------------

    def _open_tunnel(self):
        """Open GTP-U tunnel for SIP traffic."""
        self.tunnel = GtpUTunnel(
            upf_ip=self.ims_upf_ip,
            teid=self.ims_teid,
            ue_ims_ip=self.ims_ipv4,
            gnb_ip=self.gnb_address,
            qfi=getattr(self, "ims_qfi", None),
        )
        self.tunnel.start_listener()
        logger.info(
            f"GTP-U tunnel opened: UE({self.ims_ipv4}) -> "
            f"{self.tunnel_endpoint_name}({self.ims_upf_ip}) "
            f"TEID=0x{int(self.ims_teid, 16):08x}"
        )

    def sip_register(self) -> bool:
        """
        Perform IMS SIP registration through the GTP-U tunnel.

        Flow:
          1. Send REGISTER with empty Authorization
          2. Receive 401 with WWW-Authenticate (nonce, ck, ik)
          3. Compute AKA response
          4. Send REGISTER with Authorization
          5. Receive 200 OK
        """
        if not self.tunnel:
            self._open_tunnel()

        ue_port = 5060
        branch = _gen_branch()
        self.sip_call_id = _gen_call_id(self.ims_ipv4)
        self.sip_from_tag = _gen_tag()
        uri = f"sip:{self.ims_domain}"

        logger.info(f"Phase 2: IMS SIP Registration")
        logger.info(f"  UE IMS IP: {self.ims_ipv4}, P-CSCF: {self.pcscf_ip}:{self.pcscf_port}")

        # --- Step 1: Initial REGISTER (no auth) ---
        logger.info("  [2.1] Sending initial SIP REGISTER (no auth)...")
        register1 = build_sip_register(
            ue_ip=self.ims_ipv4,
            ue_port=ue_port,
            imsi=self.imsi,
            ims_domain=self.ims_domain,
            pcscf_host=self.pcscf_ip,
            branch=branch,
            call_id=self.sip_call_id,
            from_tag=self.sip_from_tag,
            cseq=self.sip_cseq,
            contact_uuid=self.sip_contact_uuid,
            imei=self.imei,
        )
        self.tunnel.send_sip(register1, self.pcscf_ip, self.pcscf_port)

        # --- Step 2: Wait for 401 ---
        logger.info("  [2.2] Waiting for 401 Unauthorized...")
        resp = self.tunnel.wait_response(timeout=10.0, call_id=self.sip_call_id)
        if resp is None:
            logger.error("  No SIP response received (401 expected). "
                         "Check GTP-U routing, P-CSCF reachability and captures.")
            return False

        status = resp.get("status_code", 0)
        logger.info(f"  Received SIP {status} {resp.get('reason', '')}")

        if status == 200:
            logger.info("  SIP REGISTER succeeded without auth challenge (already registered?)")
            self.registered = True
            return True

        if status != 401:
            logger.warning(f"  Unexpected status code: {status} (expected 401)")
            if 200 <= status < 300:
                self.registered = True
                return True
            return False

        # --- Step 3: Parse WWW-Authenticate and compute AKA response ---
        logger.info("  [2.3] Computing IMS AKA response...")
        www_auth = resp["headers"].get("WWW-Authenticate", "")
        auth_params = parse_www_authenticate(www_auth)

        nonce = auth_params.get("nonce", "")
        algorithm = auth_params.get("algorithm", "AKAv1-MD5")
        realm = auth_params.get("realm", self.ims_domain)

        logger.info(f"    Algorithm: {algorithm}")
        logger.info(f"    Nonce: {nonce[:40]}...")
        logger.info(f"    Realm: {realm}")

        if not nonce:
            logger.error("  No nonce in 401 challenge!")
            return False

        try:
            response_hex, res_hex, ck_hex = compute_ims_aka_response(
                nonce_b64=nonce,
                ki_hex=self.ki,
                opc_hex=self.opc,
                imsi=self.imsi,
                ims_domain=self.ims_domain,
                method="REGISTER",
                uri=uri,
            )
            logger.info(f"    RES: {res_hex}")
            logger.info(f"    CK:  {ck_hex}")
            logger.info(f"    Digest response: {response_hex}")
        except Exception as e:
            logger.error(f"  IMS AKA computation failed: {e}")
            import traceback
            traceback.print_exc()
            return False

        # --- Step 4: Send authenticated REGISTER ---
        logger.info("  [2.4] Sending authenticated SIP REGISTER...")
        self.sip_cseq += 1
        branch2 = _gen_branch()

        auth_header = (
            f'Authorization: Digest uri="{uri}",'
            f'username="{self.imsi}@{self.ims_domain}",'
            f'response="{response_hex}",'
            f'realm="{realm}",'
            f'nonce="{nonce}",'
            f'algorithm={algorithm}'
        )

        register2 = build_sip_register(
            ue_ip=self.ims_ipv4,
            ue_port=ue_port,
            imsi=self.imsi,
            ims_domain=self.ims_domain,
            pcscf_host=self.pcscf_ip,
            branch=branch2,
            call_id=self.sip_call_id,
            from_tag=self.sip_from_tag,
            cseq=self.sip_cseq,
            contact_uuid=self.sip_contact_uuid,
            imei=self.imei,
            auth_header=auth_header,
        )
        self.tunnel.send_sip(register2, self.pcscf_ip, self.pcscf_port)

        # --- Step 5: Wait for 200 OK ---
        logger.info("  [2.5] Waiting for 200 OK...")
        resp2 = self.tunnel.wait_response(timeout=10.0, call_id=self.sip_call_id)
        if resp2 is None:
            logger.error("  No response to authenticated REGISTER. "
                         "Check P-CSCF/S-CSCF logs and captures.")
            return False

        status2 = resp2.get("status_code", 0)
        logger.info(f"  Received SIP {status2} {resp2.get('reason', '')}")

        if 200 <= status2 < 300:
            self.registered = True
            logger.info("  SIP REGISTER successful! UE is now IMS registered.")
            return True

        logger.error(f"  SIP REGISTER failed with {status2}")
        return False

    # ------------------------------------------------------------------
    # Phase 3: VoNR Call (SIP INVITE)
    # ------------------------------------------------------------------

    def make_vonr_call(self, rtp_port: int = 49000) -> bool:
        """
        Initiate a VoNR call by sending SIP INVITE through GTP-U.

        Args:
            rtp_port: Local RTP port for media

        Returns:
            True if call was established (200 OK received)
        """
        if not self.registered:
            logger.warning("UE not IMS registered, attempting registration first...")
            if not self.sip_register():
                return False

        logger.info(f"Phase 3: VoNR Call Setup")
        logger.info(f"  Caller: {self.caller_phone}@{self.ims_domain}")
        logger.info(f"  Callee: {self.callee_phone}@{self.ims_domain}")

        branch = _gen_branch()
        call_id = _gen_call_id(self.ims_ipv4)
        from_tag = _gen_tag()
        self.sip_cseq += 1
        invite_cseq = self.sip_cseq

        # Dialog state for teardown. BYE/CANCEL must carry the INVITE's own
        # Call-ID and tags: the previous code sent a BYE built from
        # self.sip_call_id - the *REGISTER's* Call-ID - so the P-CSCF answered
        # 403 "Originating subsequent requests outside dialog not allowed".
        self.call_dialog = {
            "call_id": call_id,
            "from_tag": from_tag,
            "to_tag": "",
            "branch": branch,
            "invite_cseq": invite_cseq,
            "remote_target": f"sip:{self.callee_phone}@{self.ims_domain}",
            "confirmed": False,
            "route_hdr": "",
            "rtp_port": rtp_port,
        }

        # --- INVITE ---
        logger.info("  [3.1] Sending SIP INVITE...")
        invite = build_sip_invite(
            ue_ip=self.ims_ipv4,
            ue_port=5060,
            caller_imsi=self.imsi,
            caller_phone=self.caller_phone,
            callee_phone=self.callee_phone,
            ims_domain=self.ims_domain,
            branch=branch,
            call_id=call_id,
            from_tag=from_tag,
            cseq=self.sip_cseq,
            contact_uuid=self.sip_contact_uuid,
            rtp_ip=self.ims_ipv4,
            rtp_port=rtp_port,
        )
        self.tunnel.send_sip(invite, self.pcscf_ip, self.pcscf_port)

        # --- Wait for responses ---
        to_tag = ""
        route_hdr = ""
        remote_media = None
        call_established = False
        contact_uri = f"sip:{self.sip_contact_uuid}@{self.ims_ipv4}:5060"
        remote_target = self.call_dialog["remote_target"]
        to_uri = f"tel:{self.callee_phone};phone-context={self.ims_domain}"
        from_uri = f"sip:{self.caller_phone}@{self.ims_domain}"

        for i in range(10):
            logger.info(f"  [3.{i+2}] Waiting for SIP response...")
            # final_only=False is essential here: the MMTEL flow is driven by
            # its *provisional* responses - 183 carries the SDP answer that must
            # be PRACKed and 180 signals alerting. With the default
            # final_only=True every 1xx was discarded and the 183/180 branches
            # below could never execute.
            resp = self.tunnel.wait_response(timeout=10.0, final_only=False,
                                             call_id=call_id)
            if resp is None:
                logger.info("  No more responses (call flow may be complete)")
                break

            status = resp.get("status_code", 0)
            logger.info(f"  Received SIP {status} {resp.get('reason', '')}")

            headers = resp.get("headers", {})

            # The 200 OK to our own PRACK/UPDATE shares this Call-ID, so it must
            # be told apart from the INVITE's responses by the CSeq method -
            # otherwise a PRACK's 200 OK is mistaken for "call answered".
            cseq_hdr = _hdr(headers, "CSeq")
            cseq_method = cseq_hdr.split()[-1].upper() if cseq_hdr else ""
            if cseq_method and cseq_method != "INVITE":
                logger.info(f"  (in-dialog {status} for {cseq_method}, not the "
                            f"INVITE response)")
                continue

            to_hdr = _hdr(headers, "To")
            if "tag=" in to_hdr:
                to_tag = to_hdr.split("tag=")[1].split(";")[0].split(">")[0].strip()
                self.call_dialog["to_tag"] = to_tag
            contact_hdr = _hdr(headers, "Contact")
            if contact_hdr and "<" in contact_hdr:
                remote_target = contact_hdr.split("<")[1].split(">")[0]
                self.call_dialog["remote_target"] = remote_target

            # RFC 3261 12.1.1: the UAC takes the dialog's route set from the
            # first response that forms the dialog - the reliable 183 here, or
            # the 200 OK. Every in-dialog request that follows (PRACK, UPDATE,
            # ACK, BYE) has to repeat that set as Route: headers, or the
            # proxies that Record-Routed themselves are bypassed and the
            # P-CSCF's route[WITHINDLG] fails loose_route() and answers
            # "404 Not here". Learned once; later responses must not replace it.
            if not route_hdr:
                route_hdr = _route_header(headers, reverse=True)
                if route_hdr:
                    self.call_dialog["route_hdr"] = route_hdr
                    hops = len(_hdr_all(headers, "Record-Route"))
                    logger.info(f"  Dialog route set learned: {hops} hop(s), "
                                f"first = {route_hdr.splitlines()[0]}")

            # The far end's media address arrives in the SDP of the first
            # response that carries one - the 183 here, or the 200 OK. rtpengine
            # has rewritten c=/m= to its own relay address, so this is where our
            # RTP has to go; sending to the UE IP in our own offer would put the
            # media on a path no relay is listening on. Learned once, like the
            # route set, so a later re-offer cannot silently move the stream.
            if not remote_media:
                remote_media = parse_sdp_media(resp.get("body", ""))

            if status == 100:
                logger.info("  100 Trying received")
                continue

            elif status == 183:
                logger.info("  183 Session Progress - SDP answer received")
                rseq = _hdr(headers, "RSeq") or "1"

                logger.info("  Sending PRACK...")
                self.sip_cseq += 1
                prack = (
                    f"PRACK {remote_target} SIP/2.0\r\n"
                    f"Via: SIP/2.0/UDP {self.ims_ipv4}:5060;branch={_gen_branch()}\r\n"
                    f"From: <{from_uri}>;tag={from_tag}\r\n"
                    f"To: <{to_uri}>;tag={to_tag}\r\n"
                    f"CSeq: {self.sip_cseq} PRACK\r\n"
                    f"Call-ID: {call_id}\r\n"
                    f"Max-Forwards: 70\r\n"
                    f"{route_hdr}"
                    f"Contact: <{contact_uri}>\r\n"
                    # RFC 3262: RAck = <RSeq of the reliable provisional> <CSeq
                    # number of the INVITE> INVITE. This used to be built from
                    # the already-incremented self.sip_cseq, naming a CSeq that
                    # never existed, so the PRACK could not be matched.
                    f"RAck: {rseq} {invite_cseq} INVITE\r\n"
                    f"Content-Length: 0\r\n\r\n"
                )
                self.tunnel.send_sip(prack, self.pcscf_ip, self.pcscf_port)

                logger.info("  Sending UPDATE (QoS reservation complete)...")
                self.sip_cseq += 1
                update = (
                    f"UPDATE {remote_target} SIP/2.0\r\n"
                    f"Via: SIP/2.0/UDP {self.ims_ipv4}:5060;branch={_gen_branch()}\r\n"
                    f"From: <{from_uri}>;tag={from_tag}\r\n"
                    f"To: <{to_uri}>;tag={to_tag}\r\n"
                    f"CSeq: {self.sip_cseq} UPDATE\r\n"
                    f"Call-ID: {call_id}\r\n"
                    f"Max-Forwards: 70\r\n"
                    f"{route_hdr}"
                    f"Contact: <{contact_uri}>\r\n"
                    f"Content-Length: 0\r\n\r\n"
                )
                self.tunnel.send_sip(update, self.pcscf_ip, self.pcscf_port)

            elif status == 180:
                logger.info("  180 Ringing - callee is alerting")

            elif status == 200:
                logger.info("  200 OK - Call answered!")
                # ACK repeats the INVITE's CSeq number with method ACK; a
                # freshly incremented CSeq would start a new transaction the
                # callee cannot correlate with the dialog.
                logger.info("  Sending ACK...")
                ack = build_sip_ack(
                    ue_ip=self.ims_ipv4,
                    ue_port=5060,
                    from_uri=from_uri,
                    to_uri=to_uri,
                    to_tag=to_tag,
                    from_tag=from_tag,
                    call_id=call_id,
                    cseq=invite_cseq,
                    branch=_gen_branch(),
                    target_uri=remote_target,
                    route_hdr=route_hdr,
                )
                self.tunnel.send_sip(ack, self.pcscf_ip, self.pcscf_port)
                self.call_dialog["confirmed"] = True
                call_established = True
                break

            elif status >= 300:
                logger.warning(f"  Call failed with {status}")
                # A final >=3xx is ACKed by the transaction layer, then the
                # (early) dialog is gone.
                ack = build_sip_ack(
                    ue_ip=self.ims_ipv4,
                    ue_port=5060,
                    from_uri=from_uri,
                    to_uri=to_uri,
                    to_tag=to_tag,
                    from_tag=from_tag,
                    call_id=call_id,
                    cseq=invite_cseq,
                    branch=_gen_branch(),
                    target_uri=remote_target,
                    route_hdr=route_hdr,
                )
                self.tunnel.send_sip(ack, self.pcscf_ip, self.pcscf_port)
                self.call_dialog["confirmed"] = False
                break

        if call_established:
            logger.info("  VoNR call established! Media session active.")
            logger.info(f"  RTP (originating leg): {self.ims_ipv4}:{rtp_port}")
            # Start media only now: the dialog is confirmed and the QoS
            # preconditions declared in the offer were satisfied by the UPDATE.
            self.tunnel.start_media(rtp_port, remote_media, leg="originating")
        else:
            logger.info("  VoNR call setup did not complete (check capture for progress)")

        return call_established

    def end_call(self):
        """Tear the VoNR call down: BYE if confirmed, CANCEL if only early.

        Which request is legal depends on the dialog state reached in
        make_vonr_call(). Sending BYE when no dialog was ever confirmed - or
        building it from the REGISTER's Call-ID and From tag, as this used to -
        draws a 403 "Originating subsequent requests outside dialog not
        allowed" from the P-CSCF, and that stray 403 then sits in the tunnel
        queue until the next transaction (the SMS MESSAGE) picks it up as its
        own answer.
        """
        if not self.tunnel:
            return

        dialog = self.call_dialog
        if not dialog:
            logger.info("No VoNR dialog to terminate (INVITE was never sent)")
            return

        # Stop our media before the teardown request goes out: once the BYE is
        # on the wire the session is over, and RTP sent afterwards would be
        # media for a dialog the network has already torn down.
        self.tunnel.stop_media(dialog.get("rtp_port"))

        call_id = dialog["call_id"]
        from_tag = dialog["from_tag"]
        to_tag = dialog.get("to_tag", "")
        from_uri = f"sip:{self.caller_phone}@{self.ims_domain}"
        to_uri = f"tel:{self.callee_phone};phone-context={self.ims_domain}"
        remote_target = (dialog.get("remote_target")
                         or f"sip:{self.callee_phone}@{self.ims_domain}")

        if dialog.get("confirmed"):
            self.sip_cseq += 1
            bye = build_sip_bye(
                ue_ip=self.ims_ipv4,
                ue_port=5060,
                from_uri=from_uri,
                to_uri=to_uri,
                to_tag=to_tag,
                from_tag=from_tag,
                call_id=call_id,
                cseq=self.sip_cseq,
                branch=_gen_branch(),
                target_uri=remote_target,
                route_hdr=dialog.get("route_hdr", ""),
            )
            self.tunnel.send_sip(bye, self.pcscf_ip, self.pcscf_port)
            logger.info("BYE sent - confirmed VoNR dialog terminated")
            self._drain_teardown_response("BYE", call_id)

        elif to_tag:
            # Only an early dialog exists (a 1xx with a to-tag arrived, no 2xx),
            # so RFC 3261 requires CANCEL rather than BYE. CANCEL repeats the
            # INVITE's Via branch and its CSeq number with method CANCEL, and
            # copies the INVITE's To header *without* a tag.
            cancel = (
                f"CANCEL {remote_target} SIP/2.0\r\n"
                f"Via: SIP/2.0/UDP {self.ims_ipv4}:5060;branch={dialog['branch']}\r\n"
                f"From: <{from_uri}>;tag={from_tag}\r\n"
                f"To: <{to_uri}>\r\n"
                f"CSeq: {dialog['invite_cseq']} CANCEL\r\n"
                f"Call-ID: {call_id}\r\n"
                f"Max-Forwards: 70\r\n"
                f"Content-Length: 0\r\n\r\n"
            )
            self.tunnel.send_sip(cancel, self.pcscf_ip, self.pcscf_port)
            logger.info("CANCEL sent - early VoNR dialog abandoned")
            self._drain_teardown_response("CANCEL", call_id)

        else:
            logger.info("VoNR call never reached a dialog - nothing to terminate")

        self.call_dialog = None

    def _drain_teardown_response(self, method: str, call_id: str) -> None:
        """Consume the reply to BYE/CANCEL so it cannot contaminate the next
        transaction's ``wait_response()``."""
        resp = self.tunnel.wait_response(timeout=5.0, call_id=call_id)
        if resp:
            logger.info(f"  {method} answered: SIP {resp.get('status_code')} "
                        f"{resp.get('reason', '')}")

    # ------------------------------------------------------------------
    # Phase 4: SMS over IMS (SIP MESSAGE with RP-DATA)
    # ------------------------------------------------------------------

    def send_sms(self,
                 sms_text: str,
                 dest_number: str = None,
                 smsc_number: str = None) -> bool:
        """
        Send a mobile-originated SMS over IMS (3GPP TS 24.341).

        Encodes an RP-DATA (SMS-SUBMIT) PDU and carries it in a SIP MESSAGE
        request with Content-Type 'application/vnd.3gpp.sms', sent to the
        IP-SM-GW (SMSC) through the GTP-U tunnel.

        Args:
            sms_text:     message payload (GSM 7-bit)
            dest_number:  recipient (TP-DA); defaults to self.callee_phone
            smsc_number:  SMSC / IP-SM-GW (RP-DA + Request-URI); defaults to
                          self.smsc_number

        Returns:
            True if a 2xx was received, or the MESSAGE was sent without a
            downlink response (verify via capture). False on hard failure.
        """
        if not self.registered:
            logger.warning("UE not IMS registered, attempting registration first...")
            if not self.sip_register():
                return False
        if not self.tunnel:
            self._open_tunnel()

        dest = dest_number or self.callee_phone
        smsc = smsc_number or self.smsc_number
        if not smsc:
            logger.error("No SMSC address configured (use --smsc / SMSC_ADDR); "
                         "cannot route SMS over IMS")
            return False

        self.sip_cseq += 1
        rp_ref = self.sip_cseq & 0x7F

        logger.info("Phase 4: SMS over IMS (SIP MESSAGE)")
        logger.info(f"  Recipient (TP-DA): {dest}")
        logger.info(f"  SMSC (RP-DA):      {smsc}")
        logger.info(f"  Text:              {sms_text!r}")

        try:
            rp_data = build_rp_data_sms(
                sms_text=sms_text,
                dest_number=dest,
                smsc_number=smsc,
                rp_ref=rp_ref,
            )
        except Exception as e:
            logger.error(f"  Failed to encode RP-DATA: {e}")
            return False
        logger.debug(f"  RP-DATA ({len(rp_data)}B): {rp_data.hex()}")

        # Request-URI: full SIP/tel URI if given, else derive from SMSC number
        if smsc.startswith("sip:") or smsc.startswith("tel:"):
            smsc_uri = smsc
        else:
            smsc_uri = f"sip:{smsc}@{self.ims_domain}"

        sms_call_id = _gen_call_id(self.ims_ipv4)
        sip_msg = build_sip_message_sms(
            ue_ip=self.ims_ipv4,
            ue_port=5060,
            from_uri=f"sip:{self.imsi}@{self.ims_domain}",
            smsc_uri=smsc_uri,
            branch=_gen_branch(),
            call_id=sms_call_id,
            from_tag=_gen_tag(),
            cseq=self.sip_cseq,
            rp_data=rp_data,
        )
        self.tunnel.send_sip(sip_msg, self.pcscf_ip, self.pcscf_port)
        logger.info(f"  SIP MESSAGE sent -> {smsc_uri}")

        # Correlated by Call-ID: the tunnel also carries the terminating leg of
        # the voice call and the RP-ACK deliveries, and an uncorrelated read
        # returns whichever datagram happens to arrive first.
        resp = self.tunnel.wait_response(timeout=10.0, call_id=sms_call_id)
        if resp is None:
            logger.warning("  No response to SIP MESSAGE "
                           "(verify via capture: tshark -Y 'sip.CSeq.method==\"MESSAGE\"')")
            return True
        status = resp.get("status_code", 0)
        logger.info(f"  Received SIP {status} {resp.get('reason', '')}")
        if status == 200:
            logger.info("  SMS accepted by SMSC (200 OK)")
            return True
        if 200 <= status < 300:
            return True
        logger.warning(f"  SMSC returned {status}")
        return False

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def _hold_tunnel_for_inbound(self, quiet_s: float = 1.5,
                                 max_s: float = 6.0) -> None:
        """Keep the tunnel open until inbound SIP deliveries stop arriving.

        The receive thread does the answering; this only waits. ``quiet_s``
        without a new inbound request ends the hold early, so a run with
        nothing left to receive costs ``quiet_s`` rather than ``max_s``.
        """
        logger.info(f"Holding tunnel up to {max_s:.0f}s for inbound deliveries "
                    f"(terminating-leg BYE, SMSC MT RP-ACK)...")
        before = len(self.tunnel.inbound_requests)
        seen = before
        last_change = deadline_start = time.time()
        deadline = deadline_start + max_s
        while time.time() < deadline:
            time.sleep(0.1)
            now = len(self.tunnel.inbound_requests)
            if now != seen:
                seen = now
                last_change = time.time()
            elif time.time() - last_change >= quiet_s:
                break
        logger.info(f"  answered {seen - before} further inbound request(s) "
                    f"while holding the tunnel")

    def run(self, skip_call: bool = False,
            sms_text: str = None, sms_dest: str = None) -> bool:
        """
        Run the complete VoNR session establishment flow.

        Args:
            skip_call: If True, only do SIP REGISTER (no INVITE)
            sms_text:  If set, send an MO SMS over IMS after the call phase
            sms_dest:  SMS recipient (TP-DA); defaults to callee_phone

        Returns:
            True if all phases succeeded
        """
        print(f"\n{'='*70}")
        print(f"  {self.session_name} Session Establishment ({self.access_name} IMS + SIP)")
        print(f"{'='*70}")
        print(f"  IMSI:       {self.imsi}")
        print(f"  IMS Domain: {self.ims_domain}")
        print(f"  P-CSCF:     {self.pcscf_ip}:{self.pcscf_port}")
        print(f"  {self.tunnel_endpoint_name}: learned from {self.tunnel_endpoint_source}")
        print(f"  gNB:        {self.gnb_address}")
        print(f"  AMF:        {self.amf_address}")
        print(f"  Caller:     {self.caller_phone}")
        print(f"  Callee:     {self.callee_phone}")
        if sms_text is not None:
            print(f"  SMSC:       {self.smsc_number or '(unset)'}")
            print(f"  SMS:        {sms_text!r}")
        print(f"{'='*70}\n")

        # Phase 1: 5G Registration + PDU Sessions
        if not self.establish_pdu_sessions():
            logger.error("Phase 1 FAILED: PDU session establishment")
            return False

        # Phase 2: SIP Registration. A call or SMS must never be attempted on
        # top of an unconfirmed registration.
        if not self.sip_register():
            logger.error("Phase 2 FAILED: IMS SIP registration")
            self.close()
            return False

        # Phase 3: Call (optional)
        call_ok = False
        if not skip_call:
            call_ok = self.make_vonr_call()
            if call_ok:
                logger.info("Holding established call for 5 seconds...")
                time.sleep(5)
            self.end_call()

        # Phase 4: SMS over IMS (optional)
        sms_sent = False
        if sms_text is not None:
            sms_sent = self.send_sms(sms_text=sms_text, dest_number=sms_dest)

        # Phase 5: let the network finish talking to us.
        #
        # Two deliveries land *after* the transaction that provoked them has
        # already been answered, and closing the tunnel straight after the
        # summary used to cut both off:
        #   - the BYE for the terminating leg, which follows our own MO BYE;
        #   - the SMSC's RP-ACK, sent as a separate inbound MESSAGE a few
        #     hundred ms after the 202 Accepted to our MO MESSAGE. In run11 it
        #     arrived 45 ms after close(), went unanswered, and was
        #     retransmitted three times into a P-CSCF 408 -> S-CSCF 408 ->
        #     I-CSCF "500 Error forwarding towards next S-CSCF".
        # Holding the receive thread turns both into answered requests.
        if self.tunnel is not None and (call_ok or sms_sent):
            self._hold_tunnel_for_inbound()

        # Summary
        logger.info("")
        logger.info("=" * 70)
        logger.info(f"{self.session_name} Session Summary:")
        logger.info(f"  {self.access_name} Registration:  OK")
        logger.info(f"  Internet PDU:     OK")
        logger.info(f"  IMS PDU:          OK (IPv4={self.ims_ipv4}, "
                    f"{self.tunnel_endpoint_name}={self.ims_upf_ip})")
        logger.info(f"  SIP REGISTER:     {'OK' if self.registered else 'Sent (verify via capture)'}")
        if not skip_call:
            logger.info(f"  {self.session_name} Call:        "
                        f"{'ESTABLISHED (INVITE -> 200 OK -> ACK)' if call_ok else 'NOT established (see log/capture)'}")
        if sms_text is not None:
            logger.info(f"  SMS over IMS:     {'OK' if sms_sent else 'Failed'}")
        # Terminating side: requests the network delivered *to* this UE and that
        # this simulator answered (MT RP-ACK, and the callee leg of the call).
        if self.tunnel is not None and self.tunnel.tcp_connections:
            logger.info(f"  SIP/TCP conns:    {self.tunnel.tcp_connections} "
                        f"(P-CSCF udp_mtu=1300 fallback)")
        if self.tunnel is not None and self.tunnel.inbound_requests:
            counts = {}
            for method, _cid in self.tunnel.inbound_requests:
                counts[method] = counts.get(method, 0) + 1
            logger.info("  Inbound SIP:      "
                        + ", ".join(f"{k}x{v}" for k, v in sorted(counts.items())))
            # Latched flags, not the live ones: the inbound BYE that ends a
            # successful call clears ans_final_sent/ans_confirmed, so reading
            # those here reported "not answered" for a call that had been
            # answered, ACKed and then torn down correctly.
            t = self.tunnel
            if t.ans_confirmed_once:
                leg = "answered (ACK confirmed)"
            elif t.ans_answered_once:
                leg = "answered"
            elif t.ans_cancelled_once:
                leg = "CANCEL received before answering"
            else:
                leg = "not answered"
            if t.ans_closed_by_bye:
                leg += ", then closed by inbound BYE"
            logger.info(f"  Terminating leg:  {leg}")
        # Media is reported only when some actually flowed, so a --skip-call run
        # does not print a misleading zero-packet line.
        if (self.tunnel is not None
                and (self.tunnel.rtp_tx_packets or self.tunnel.rtp_rx_packets)):
            logger.info(f"  RTP media:        {self.tunnel.rtp_tx_packets} pkt "
                        f"sent ({self.tunnel.rtp_tx_bytes}B), "
                        f"{self.tunnel.rtp_rx_packets} pkt received "
                        f"({self.tunnel.rtp_rx_bytes}B) - AMR comfort noise, "
                        f"no codec")
        logger.info("=" * 70)
        logger.info("")
        logger.info("Verification commands:")
        logger.info(f"  # Capture SIP on docker network:")
        logger.info(f"  tshark -i docker_open5gs_default -Y 'sip' -f 'port 5060 or port 4060 or port 6060'")
        logger.info(f"  # Capture GTP-U on UPF:")
        logger.info(f"  tshark -i docker_open5gs_default -Y 'gtp' -f 'port 2152'")
        logger.info(f"  # Check P-CSCF logs:")
        logger.info(f"  docker logs pcscf --tail 50")
        logger.info(f"  # Check S-CSCF logs:")
        logger.info(f"  docker logs scscf --tail 50")

        # A run is successful only when every requested phase completed.
        success = (self.registered
                   and (skip_call or call_ok)
                   and (sms_text is None or sms_sent))

        self.close()
        return success

    def close(self):
        """Close the SIP tunnel and the access-network context."""
        if self.tunnel:
            self.tunnel.close()
            self.tunnel = None
        if hasattr(self, '_gnb') and self._gnb is not None:
            self._gnb.close()
            self._gnb = None


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

def main():
    """Command-line entry point for VoNR session runner."""
    import argparse

    parser = argparse.ArgumentParser(
        description="VoNR Session Establishment - IMS SIP Registration & Call via GTP-U",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Run VoNR session with defaults (from docker_open5gs .env)
  python vonr_session.py

  # SIP REGISTER only (no call)
  python vonr_session.py --skip-call

  # REGISTER + SMS over IMS (no voice call)
  python vonr_session.py --skip-call --smsc 13012345600 --sms-text "Hi IMS"

  # Custom configuration. The UPF address is learned from NGAP and cannot be
  # supplied statically.
  python vonr_session.py --imsi 460090000000001 --gnb-address 192.168.55.9 \\
    --amf-address 192.168.55.53 --pcscf-ip 172.22.0.21
        """
    )

    parser.add_argument("--imsi", default="460090000000001",
                        help="Full 15-digit IMSI (default: 460090000000001)")
    parser.add_argument("--plmn", default="46009",
                        help="PLMN (MCC+MNC, default: 46009)")
    parser.add_argument("--ki", default="12341234123412341234123412340000",
                        help="Subscriber key K (hex, 32 chars)")
    parser.add_argument("--opc", default="71a121bb69baf3c0cc53fb5038a0131f",
                        help="OPc value (hex, 32 chars)")
    parser.add_argument("--gnb-address", default="192.168.55.9",
                        help="gNodeB IP address")
    parser.add_argument("--amf-address", default="192.168.55.53",
                        help="AMF IP address")
    parser.add_argument("--pcscf-ip", default="172.22.0.21",
                        help="P-CSCF SIP address")
    parser.add_argument("--pcscf-port", type=int, default=5060,
                        help="P-CSCF SIP port (default: 5060)")
    parser.add_argument("--ims-domain", default=None,
                        help="IMS home domain (auto-derived from PLMN if omitted)")
    parser.add_argument("--caller-phone", default="13012345679",
                        help="Caller phone number")
    parser.add_argument("--callee-phone", default="13012345678",
                        help="Callee phone number")
    parser.add_argument("--tac", default="000001",
                        help="Tracking Area Code")
    parser.add_argument("--skip-call", action="store_true",
                        help="Only perform SIP REGISTER, skip VoNR call")
    parser.add_argument("--sms-text", default=None,
                        help="Send an MO SMS over IMS (TS 24.341) with this text "
                             "after registration")
    parser.add_argument("--sms-dest", default=None,
                        help="SMS recipient number (TP-DA); defaults to --callee-phone")
    parser.add_argument("--smsc", default=None,
                        help="SMSC / IP-SM-GW address (RP-DA + SIP Request-URI); "
                             "a number, or a full sip:/tel: URI")
    parser.add_argument("--log-level", default="INFO",
                        choices=["DEBUG", "INFO", "WARNING", "ERROR"])

    args = parser.parse_args()

    mcc = args.plmn[:3]
    mnc = args.plmn[3:]

    runner = VoNRSessionRunner(
        mcc=mcc,
        mnc=mnc,
        imsi=args.imsi,
        ki=args.ki,
        opc=args.opc,
        gnb_address=args.gnb_address,
        amf_address=args.amf_address,
        pcscf_ip=args.pcscf_ip,
        pcscf_port=args.pcscf_port,
        ims_domain=args.ims_domain,
        caller_phone=args.caller_phone,
        callee_phone=args.callee_phone,
        smsc_number=args.smsc or "",
        tac=args.tac,
        log_level=args.log_level,
    )

    success = runner.run(skip_call=args.skip_call,
                         sms_text=args.sms_text,
                         sms_dest=args.sms_dest)
    sys.exit(0 if success else 1)


if __name__ == "__main__":
    main()
