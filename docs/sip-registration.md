# SIP Registration (IMS Registration) in Detail

`--mode vonr` performs "5G registration → IMS PDU session → GTP-U tunnel →
SIP REGISTER → (optional) VoNR call / SMS" in a single command.
`--mode volte` runs the same IMS flow over 4G: "4G attach → IMS PDN
activation → S1-U tunnel → SIP REGISTER → (optional) call / SMS". This
document walks through what happens during SIP registration phase by
phase, the prerequisites, and what each parameter does. For sending an
SMS see [sms-over-ims.md](sms-over-ims.md).

> **No static user-plane configuration.** The GTP-U endpoint used for
> SIP signalling is never taken from an environment variable or CLI
> flag. On 5G the UPF N3 address and TEID are read from the NGAP PDU
> Session Resource Setup; on 4G the SGW-U address and TEID are read
> from the S1AP E-RAB procedures. When the control plane does not
> deliver them the run fails with an explicit error instead of falling
> back to a hardcoded value.

## Prerequisites

1. **Subscription provisioned**: the target IMSI must exist in the core,
   and the core-side Ki/OPc must exactly match `--ki` / `--opc` on the
   command line (for Open5GS, provisioning must use `--enable-ims` so
   the user is also written to pyHSS — see [open5gs.md](open5gs.md))
2. **IMS core reachable**: the P-CSCF address must be correct; the IMS
   domain is auto-derived as `ims.mnc<MNC>.mcc<MCC>.3gppnetwork.org`
   and can be overridden with `--ims-domain`
3. **GTP-U downlink routing**: the UE side sends through the gNB
   address; the UPF must have an N3 route back to the gNB, otherwise
   downlink SIP messages such as the 401 / 200 OK never arrive

## Phase Overview

```
Phase 1  5G NAS registration (NGAP/SCTP): establishes internet + ims PDU sessions
         → yields the IMS-side UE IPv4, TEID, QFI and the UPF N3 address
           (learned from NGAP; missing ⇒ explicit failure)
Phase 2  Opens the GTP-U tunnel; SIP messages are GTP-U encapsulated via the UPF to the P-CSCF
Phase 3  SIP REGISTER (IMS AKA mutual authentication)
Phase 4  (Optional) VoNR call: the INVITE transaction
Phase 5  (Optional) MO SMS: SIP MESSAGE (see sms-over-ims.md)
```

### Phase 1: 5G Registration + IMS PDU Session

The tool itself plays gNB + UE, completes NGAP signalling and NAS
authentication with the AMF, and establishes two PDU sessions:
`internet` (regular data) and `ims`. The UE IPv4, TEID, QFI and UPF
address assigned to the IMS session carry all subsequent SIP signalling.
The UPF address is exactly the `transportLayerAddress` / `gTP-TEID`
pair carried in the NGAP `PDUSessionResourceSetupRequestTransfer` — if
NGAP does not provide it the run aborts with an explicit error. If
this phase fails the whole run aborts (`Phase 1 FAILED`).

### Phase 2: GTP-U Tunnel

SIP does not travel over plain UDP: SIP messages are placed inside GTP-U
packets (destination = UPF N3 address and IMS-session TEID) and the UPF
decapsulates and forwards them to the P-CSCF. Downlink messages return
via UPF → gNB to the tool. The UE-side SIP port is fixed at 5060.

### Phase 3: SIP REGISTER (IMS AKA)

```
UE                         P-CSCF → I-CSCF → S-CSCF
 |  REGISTER (no Authorization)      |
 |  (IMPI = <IMSI>@<ims-domain>)     |
 |                            401 Unauthorized
 |  (WWW-Authenticate: nonce, CK, IK, AKAv1-MD5)
 |  computes AKA response with Ki/OPc |
 |  REGISTER (with Authorization)    |
 |                              200 OK
```

1. **Initial REGISTER**: no auth header; declares the private identity
   (IMPI) to register and the Contact
2. **401 challenge**: the S-CSCF returns `WWW-Authenticate`
   (`AKAv1-MD5`, nonce, CK/IK). The tool computes the AKA digest response
   from `--ki` / `--opc`
3. **Authenticated REGISTER**: resent with `Authorization: Digest ...`,
   incremented CSeq and a fresh Via branch, keeping Call-ID and From tag
4. **200 OK**: registration complete. Any subsequent
   `SUBSCRIBE`/`NOTIFY` (registration event package) from the S-CSCF is
   answered automatically by the tool

If the 401 never arrives (usually a GTP-U downlink routing problem),
registration reports failure — the tool never sends a second REGISTER
without a challenge. Point tshark at the GTP-U and SIP interfaces to
see where the exchange stalls.

### Phase 4: VoNR Call (skipped with `--skip-call`)

Standard MMTel originating flow; the SDP offers AMR-WB/AMR plus
telephone-event (RFC 2833):

```
INVITE (SDP offer: AMR-WB/AMR, QoS preconditions)
  ← 100 Trying
  ← 183 Session Progress (SDP answer) → send PRACK + UPDATE (QoS ready)
  ← 180 Ringing
  ← 200 OK → send ACK (CSeq reuses the INVITE's number)
Call established, RTP starts (AMR silence frames, default port 49000)
Teardown: BYE in the confirmed state; CANCEL if only an early dialog
```

Details: the `Record-Route` headers in the 183 form the dialog route
set; every subsequent in-dialog request (PRACK/UPDATE/ACK/BYE) must
carry the corresponding `Route` headers, otherwise the P-CSCF answers
`404 Not here`. The `RAck` takes the 183's `RSeq` and the INVITE's CSeq.

## VoLTE (4G access) Differences

`--mode volte` reuses phases 2–5 unchanged. Phase 1 differs:

```
Phase 1 (VoLTE)  4G attach (S1AP/SCTP): default internet APN, then a separate
                 PDN Connectivity Request for the IMS APN (default "ims")
                 → E-RAB activation links the SGW-U transportLayerAddress /
                   gTP-TEID to the IMS bearer (learned from S1AP)
                 → the network-provided P-CSCF address is read from the NAS
                   Protocol Configuration Options (parameter 0x000C IPv4 / 0x0001 IPv6)
```

- **No QFI**: 4G GTP-U carries a bare GTP-U header; the 5G PDU Session
  Container (and its QFI) must not be sent to an EPC SGW-U.
- **PTI tracking**: the PDN Connectivity Request carries a procedure
  transaction identity that the Activate Default EPS Bearer Context
  Response echoes, so the IMS APN is matched even when the bearer ID is
  shared with the internet PDN.
- **Failure cases** (each aborts before any SIP is sent): the network
  rejects the IMS PDN (ESM cause reported), S1AP never delivers the
  SGW-U endpoint for the IMS bearer, or the PCO carries no usable IPv4
  P-CSCF (an explicit `--pcscf-ip` overrides PCO values, and a
  warning is logged when the override differs from the learned one).

## Parameters

| CLI | Default | Notes |
|-----|---------|-------|
| `--imsi` / `--start-imsi` | derived from `--plmn` | Full 15-digit IMSI; falls back to `--initial-imsi-index` when unset |
| `--ki` | `12341234123412341234123412340000` | Authentication key (hex) |
| `--opc` | `71a121bb69baf3c0cc53fb5038a0131f` | OPc (hex) |
| `--gnb-address` | — | 5G: the gNB address the tool impersonates (NGAP + GTP-U downlink); recommended to set explicitly |
| `--enb-address` / `--core-address` | — | VoLTE: eNodeB address / MME address (S1AP port via `--mme-port`) |
| `--pcscf-ip` / `--pcscf-port` | learned from NAS PCO / `5060` | P-CSCF SIP address (explicit override only) / port |
| `--ims-apn` | `ims` | 4G: APN requested for the IMS PDN |
| `--ims-domain` | derived from PLMN | IMS home domain: `ims.mnc<MNC>.mcc<MCC>.3gppnetwork.org` |
| `--caller-phone` / `--callee-phone` | `13012345679` / `13012345678` | Caller / callee numbers (INVITE From/To) |
| `--skip-call` | off | Register only, no call (usually combined with SMS) |
| `--smsc` / `--sms-text` / `--sms-dest` | empty | SMS parameters, see [sms-over-ims.md](sms-over-ims.md) |

> Every parameter can be given on the command line (full-parameter
> invocation); legacy `.env` reading is deprecated and will be removed.

## Full Examples

```bash
# 5G registration + IMS PDU + SIP REGISTER only
# (omitting only parameters that have built-in defaults)
coresimrunner --mode vonr --skip-call --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060

# Every parameter explicit (values match the built-in defaults); the IMS
# UPF endpoint is learned from NGAP and cannot be supplied statically
coresimrunner --mode vonr --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --caller-phone 13012345679 --callee-phone 13012345678

# VoLTE: full-parameter registration + call; SGW-U learned from S1AP,
# P-CSCF learned from NAS PCO (--pcscf-ip would only override it)
coresimrunner --mode volte --core-network open5gs \
        --plmn 46099 --imsi 460990000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --enb-address 192.168.55.9 --core-address 192.168.55.53 \
        --enb-id 1 --enb-cell-id 1000000 --tac 0001 \
        --apn internet --ims-apn ims --imeisv 4370816125816151 \
        --pcscf-port 5060 \
        --caller-phone 13012345679 --callee-phone 13012345678

# VoLTE registration only (no voice call)
coresimrunner --mode volte --core-network open5gs --skip-call \
        --plmn 46099 --imsi 460990000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --enb-address 192.168.55.9 --core-address 192.168.55.53
```

## Verification and Troubleshooting

```bash
# All SIP signalling
tshark -i <iface> -Y 'sip' -f 'port 5060 or port 4060 or port 6060'

# Just the REGISTER transaction
tshark -i <iface> -Y 'sip.CSeq.method=="REGISTER" || sip.Status-Code==401 || sip.Status-Code==200'
```

| Symptom | Likely cause |
|---------|--------------|
| Phase 1 fails (VoNR) | Wrong AMF address / PLMN / slice config, or the subscription is missing (authentication failure) |
| "NGAP did not provide the IMS UPF N3 address" | The SMF/UPF setup transfer lacked the IMS session transport info — check SMF/UPF logs and that the IMS DNN is configured in the APN/session profile |
| Phase 1 fails (VoLTE) | Attach rejected, or the IMS PDN request rejected by the network (ESM cause is logged, e.g. unknown APN, no subscription) |
| "S1AP did not provide the IMS SGW-U address" | The E-RAB Setup for the IMS bearer carried no usable transport address — check MME/SGW-C logs and the SGW-U advertise address |
| "no usable IPv4 P-CSCF was learned" | The NAS PCO had no IPv4 P-CSCF (or only IPv6). Verify the IMS PDN PCO config on the core side, or pass `--pcscf-ip` explicitly |
| No 401 arrives | GTP-U downlink routing broken: the UPF/SGW-U has no route back to `--gnb-address` / `--enb-address`; check switching/container networking |
| Registration fails after 401 | Ki/OPc mismatch with the core, or missing IMS data in pyHSS (re-provision with `--enable-ims`) |
| 403 received | Usually an out-of-dialog request (e.g. a BYE with the wrong Call-ID/tag) or an S-CSCF service profile issue — check P-CSCF/S-CSCF logs |
| INVITE answered 404 Not here | In-dialog request missing its `Route` headers (Record-Route route set not applied) — handled by this tool; watch for it in custom code |
| Call established but no RTP | The remote SDP media address was rewritten by rtpengine; RTP must go to the address parsed from the 183/200, not the UE IP |
