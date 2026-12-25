# Sending an SMS (SMS over IMS) in Detail

CoreSimRunner supports **mobile-originated SMS over IMS** per 3GPP
TS 24.341: an RP-DATA PDU carried inside a SIP `MESSAGE` request, sent
via the P-CSCF to the IP-SM-GW (SMSC). SMS is not a standalone mode — it
is an additional phase of `--mode vonr`.

## Prerequisites

1. All [SIP registration](sip-registration.md) prerequisites: a
   provisioned subscription (for Open5GS provision with `--enable-ims`
   so the user is written to pyHSS), a reachable IMS core, and working
   GTP-U downlink routing
2. **An SMSC address**: an SMS needs a reachable IP-SM-GW/SMSC.
   `--smsc` accepts:
   - a number, e.g. `13012345600` → automatically composed into
     `sip:13012345600@<ims-domain>`
   - a full URI: `sip:smsc@ims.example.com` or `tel:13012345600`
   - the address must match the SMSC actually deployed in the IMS
     core, otherwise the request is rejected or black-holed

## Sending Flow

```
Phase 1-3  5G registration + IMS PDU session + SIP REGISTER (vonr phases)
Phase 4    (Optional) VoNR call and hangup
Phase 5    SMS:
  1. Encode RP-DATA (MO): the RP layer (TS 24.011) wraps a TP-layer
     SMS-SUBMIT (TS 23.040) — the destination number goes into TP-DA,
     the body is encoded in the GSM 7-bit default alphabet;
     RP-DA = SMSC; RP-Reference = CSeq & 0x7F
  2. Send a SIP MESSAGE:
     Request-URI  = sip:<smsc>@<ims-domain> (or the full URI)
     Content-Type = application/vnd.3gpp.sms
     Body         = RP-DATA binary
     From         = sip:<IMSI>@<ims-domain>
  3. Wait for the response: a 200 OK from the SMSC means accepted;
     MT-direction RP-ACK deliveries are answered automatically by the
     tool's inbound handler thread
```

Key points:

- **Fixed order**: the SMS goes out after SIP registration; if a voice
  call is also requested, the SMS is sent after the call is torn down
  (BYE/CANCEL completes), preventing interleaved messages
- **Call-ID correlation**: the SIP MESSAGE uses its own Call-ID; while
  waiting, responses are correlated by Call-ID so they cannot be
  confused with voice-dialog or RP-ACK traffic
- **No response ≠ failure**: if the GTP-U downlink routing is broken
  the MESSAGE has still been sent; the tool tells you to verify with a
  capture (below)

## Parameters

| CLI | Default | Notes |
|-----|---------|-------|
| `--sms-text` | empty | Message body (GSM 7-bit). **Setting this enables the SMS phase** |
| `--smsc` | empty | SMSC / IP-SM-GW address (a number or a full `sip:`/`tel:` URI) — required |
| `--sms-dest` | same as `--callee-phone` | Recipient number (TP-DA) |
| `--skip-call` | off | Register + SMS only, no voice call |

> Legacy `.env` keys `SMSC_ADDR` / `SMS_TEXT` / `SMS_DEST` still work
> but are deprecated and will be removed — use the CLI options.

## Usage Examples

```bash
# Register + send an SMS (no voice call)
coresimrunner --mode vonr --skip-call --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --smsc 13012345600 --sms-text "Hello IMS" --sms-dest 13012345678

# Register + VoNR call + SMS after hangup (one full session)
coresimrunner --mode vonr --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --caller-phone 13012345679 --callee-phone 13012345678 \
        --smsc 13012345600 --sms-text "Hi" --sms-dest 13012345678

# Every IMS parameter explicit
coresimrunner --mode vonr --skip-call --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --smsc 13012345600 --sms-text "Hello IMS" --sms-dest 13012345678
```

Successful log example:

```
Phase 4: SMS over IMS (SIP MESSAGE)
  Recipient (TP-DA): 13012345678
  SMSC (RP-DA):      13012345600
  Text:              'Hello IMS'
  SIP MESSAGE sent -> sip:13012345600@ims.mnc009.mcc460.3gppnetwork.org
  Received SIP 200 OK
  SMS accepted by SMSC (200 OK)
```

## Verification

```bash
# Capture the SIP MESSAGE transaction
tshark -i <iface> -Y 'sip.CSeq.method=="MESSAGE"'

# Expand the RP-DATA payload (decodes application/vnd.3gpp.sms)
tshark -i <iface> -Y 'sip.CSeq.method=="MESSAGE"' -V | less
```

## Troubleshooting

| Symptom | Likely cause |
|---------|--------------|
| `No SMSC address configured` | `--smsc` not set (legacy `SMSC_ADDR` deprecated) |
| SMS phase never starts | `--sms-text` not set — it is the switch for the SMS phase |
| MESSAGE sent but no response | GTP-U downlink routing broken (same troubleshooting as SIP registration), or the SMSC is not deployed / address wrong |
| SMSC returns 4xx/5xx | SMSC-side configuration: check the IP-SM-GW route and whether the user has the SMS service enabled |
| RP-DATA encoding fails | Missing `pycrate` dependency (pulled in by a normal install), or body characters outside the GSM 7-bit alphabet |
