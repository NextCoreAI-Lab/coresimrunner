# Message Flows

This document lists the messages handled by CoreSimRunner for registration,
session establishment, IMS registration, voice calls and SMS. It describes
the successful main flow and the important alternate paths implemented by
the tool.

- NGAP and S1AP exchanges are named by their **NAS message type**. RAN
  resource-setup messages that only carry NAS are not listed as separate
  flow entries.
- SIP exchanges use the **SIP method or response type**.
- `UE` includes the RAN-side encapsulation performed by the simulated
  gNB/eNB. Core-internal transactions are shown only where they clarify the
  NAS flow, such as AMF/SMF session creation.
- Entries are chronological and contain no timestamps.

## 1. Registration and Session Establishment

### 1.1 5G Registration (NAS over NGAP)

```text
UE: Send Registration Request
AMF: Handle Registration Request
AMF: Send Authentication Request (RAND, AUTN)
UE: Handle Authentication Request and derive RES, CK, IK and KSEAF
UE: Send Authentication Response (RES)
AMF: Handle Authentication Response
AMF: Send Security Mode Command
UE: Handle Security Mode Command and activate NAS security
UE: Send Security Mode Complete (NAS container: full Registration Request)
AMF: Handle Security Mode Complete
AMF: Send Registration Accept (5G-GUTI)
UE: Handle Registration Accept
UE: Send Registration Complete
AMF: Handle Registration Complete
```

The full Registration Request carried by Security Mode Complete includes the
requested NSSAI. Registration Reject and Configuration Update Command are
also recognized when the AMF sends them.

### 1.2 5G Internet PDU Session Establishment

```text
UE: Send UL NAS Transport (PDU Session Establishment Request, DNN="internet", PDU Session ID=1)
AMF: Handle PDU Session Establishment Request
AMF: Send Create SM Context Request
SMF: Receive Create SM Context Request
SMF: Send Create SM Context Response
AMF: Handle Create SM Context Response
AMF: Send DL NAS Transport (PDU Session Establishment Accept, DNN="internet")
UE: Handle PDU Session Establishment Accept
UE: Learn UE IPv4 and PDU Session ID from NAS
UE: Learn S-NSSAI, QFI, UPF N3 address and TEID from the NGAP carrier
```

PDU Session Establishment Accept has no NAS response. The subsequent RAN
resource-setup response belongs to NGAP and is therefore not shown as a NAS
message.

### 1.3 5G IMS PDU Session Establishment

After the internet session is configured, an IMS-enabled run requests a
second PDU session:

```text
UE: Send UL NAS Transport (PDU Session Establishment Request, DNN="ims", PDU Session ID=2)
AMF: Handle PDU Session Establishment Request
AMF: Send Create SM Context Request
SMF: Receive Create SM Context Request
SMF: Send Create SM Context Response
AMF: Handle Create SM Context Response
AMF: Send DL NAS Transport (PDU Session Establishment Accept, DNN="ims")
UE: Handle PDU Session Establishment Accept
UE: Learn IMS UE IPv4 and PDU Session ID from NAS
UE: Learn S-NSSAI, QFI, UPF N3 address and TEID from the NGAP carrier
```

The IMS UPF address, TEID and QFI learned here are used to encapsulate the
subsequent SIP traffic. No static user-plane endpoint is substituted when
these values are absent.

### 1.4 5G Service Recovery Before a Deferred Session Request

If the AMF has released the N2 context before the next session request, the
UE first re-establishes service. The same NAS exchange is used when Paging
triggers the recovery.

```text
UE: Send Service Request
AMF: Handle Service Request
AMF: Send Service Accept
UE: Handle Service Accept
UE: Send UL NAS Transport (deferred PDU Session Establishment Request)
```

If the network instead releases a duplicated or stale PDU session, the UE
handles PDU Session Release Command, sends PDU Session Release Complete and
then sends a fresh PDU Session Establishment Request.

### 1.5 4G Attach and Internet Default Bearer (NAS over S1AP)

```text
UE: Send Attach Request (ESM container: PDN Connectivity Request)
MME: Handle Attach Request and PDN Connectivity Request
MME: Send Authentication Request (RAND, AUTN)
UE: Handle Authentication Request and derive RES, CK, IK and KASME
UE: Send Authentication Response (RES)
MME: Handle Authentication Response
MME: Send Security Mode Command
UE: Handle Security Mode Command and activate NAS security
UE: Send Security Mode Complete
MME: Handle Security Mode Complete
MME: Send Create Session Request
SGW-C/PGW-C: Handle Create Session Request
SGW-C/PGW-C: Send Create Session Response
MME: Handle Create Session Response
MME: Send Attach Accept (ESM container: Activate Default EPS Bearer Context Request, APN="internet")
UE: Handle Attach Accept
UE: Handle Activate Default EPS Bearer Context Request and learn the internet PDN address
UE: Send Attach Complete (ESM container: Activate Default EPS Bearer Context Accept)
MME: Handle Attach Complete and Activate Default EPS Bearer Context Accept
```

The default-bearer request and response use the same EPS bearer identity and
procedure transaction identity. The S1AP Initial Context Setup and E-RAB
setup carriers are intentionally not listed as separate NAS entries.

### 1.6 4G IMS PDN Establishment

For VoLTE, the UE requests a separate IMS PDN after receiving Attach Accept:

```text
UE: Send UL NAS Transport (PDN Connectivity Request, APN="ims", PTI=n)
MME: Handle PDN Connectivity Request
MME: Send Create Session Request
SGW-C/PGW-C: Handle Create Session Request
SGW-C/PGW-C: Send Create Session Response
MME: Handle Create Session Response
MME: Send Activate Default EPS Bearer Context Request (APN="ims", PTI=n, PCO)
UE: Handle Activate Default EPS Bearer Context Request
UE: Learn IMS IPv4 and P-CSCF addresses from the PDN address and PCO
UE: Send UL NAS Transport (Activate Default EPS Bearer Context Accept, PTI=n)
MME: Handle Activate Default EPS Bearer Context Accept
```

If the MME requests the APN explicitly, the following exchange occurs before
bearer activation:

```text
MME: Send ESM Information Request
UE: Send ESM Information Response (APN="ims")
```

The UE correlates the IMS bearer by PTI, learns the SGW-U endpoint from the
associated E-RAB setup, and handles PDN Connectivity Reject as an explicit
failure rather than starting SIP.

## 2. IMS SIP Registration

This flow is shared by VoNR and VoLTE after the IMS user-plane tunnel is
ready.

```text
UE: Send SIP REGISTER (empty Authorization response)
P-CSCF: Receive and forward SIP REGISTER
I-CSCF: Forward SIP REGISTER to S-CSCF
S-CSCF: Handle SIP REGISTER
S-CSCF: Send SIP 401 Unauthorized (WWW-Authenticate: AKAv1-MD5, nonce)
P-CSCF/I-CSCF: Forward SIP 401 Unauthorized
UE: Handle SIP 401 Unauthorized
UE: Compute the IMS AKA digest response from Ki, OPc and nonce
UE: Send SIP REGISTER (Authorization: Digest response)
P-CSCF: Receive and forward authenticated SIP REGISTER
I-CSCF: Forward authenticated SIP REGISTER to S-CSCF
S-CSCF: Verify the IMS AKA response
S-CSCF: Send SIP 200 OK (REGISTER)
P-CSCF/I-CSCF: Forward SIP 200 OK
UE: Handle SIP 200 OK and mark IMS registration complete
```

The authenticated SIP REGISTER keeps the original Call-ID and From tag,
increments the REGISTER CSeq and uses a new Via branch. An immediate SIP 2xx
to the initial SIP REGISTER is also accepted. Provisional responses such as
SIP 100 Trying are consumed while waiting for the final SIP 401 or SIP 2xx
response.

While the IMS session is active, the UE also answers inbound SIP NOTIFY,
SIP OPTIONS and SIP INFO requests automatically:

```text
Network: Send SIP NOTIFY, SIP OPTIONS or SIP INFO
UE: Send SIP 200 OK for the received SIP method
```

## 3. Voice Call

### 3.1 INVITE, Reliable Provisional Response and QoS Update

The simulator implements both the originating side and the terminating side
of the MMTel flow.

```text
Caller UE: Send SIP INVITE (SDP offer: AMR-WB/AMR and telephone-event)
P-CSCF/S-CSCF: Route SIP INVITE towards the callee
Callee UE: Handle SIP INVITE and parse the SDP offer
Callee UE: Send SIP 100 Trying
Caller UE: Handle SIP 100 Trying
Callee UE: Send SIP 183 Session Progress (SDP answer, Require: 100rel, RSeq)
Caller UE: Handle SIP 183 Session Progress and learn the dialog route set
Caller UE: Send SIP PRACK (RAck references the 183 RSeq and INVITE CSeq)
Callee UE: Handle SIP PRACK
Callee UE: Send SIP 200 OK (PRACK)
Caller UE: Handle SIP 200 OK (PRACK)
Caller UE: Send SIP UPDATE (QoS reservation complete)
Callee UE: Handle SIP UPDATE
Callee UE: Send SIP 200 OK (UPDATE)
Caller UE: Handle SIP 200 OK (UPDATE)
Callee UE: Send SIP 180 Ringing
Caller UE: Handle SIP 180 Ringing
Callee UE: Send SIP 200 OK (INVITE, final SDP answer)
Caller UE: Handle SIP 200 OK (INVITE)
Caller UE: Send SIP ACK (reuses the INVITE CSeq number)
Callee UE: Handle SIP ACK and confirm the dialog
```

Responses to SIP PRACK and SIP UPDATE are distinguished from responses to
SIP INVITE by the CSeq method. RTP starts only after the dialog is confirmed
and uses the media endpoint learned from the received SDP.

### 3.2 Confirmed-Call Teardown

```text
Caller UE: Send SIP BYE (INVITE dialog Call-ID, tags and route set)
Callee UE: Handle SIP BYE and stop media
Callee UE: Send SIP 200 OK (BYE)
Caller UE: Handle SIP 200 OK (BYE)
```

The UE also answers an inbound SIP BYE with SIP 200 OK and stops the
terminating media stream.

### 3.3 Early-Dialog Cancellation and Call Failure

If only an early dialog exists, the UE uses SIP CANCEL instead of SIP BYE:

```text
Caller UE: Send SIP CANCEL (same INVITE Call-ID, Via branch and CSeq number)
Callee UE: Handle SIP CANCEL
Callee UE: Send SIP 200 OK (CANCEL)
Caller UE: Handle SIP 200 OK (CANCEL)
```

For a final SIP 3xx-6xx response to SIP INVITE, the caller sends SIP ACK for
the failed SIP INVITE transaction and does not start media.

## 4. SMS over IMS

### 4.1 Mobile-Originated SMS

```text
UE: Build RP-DATA (SMS-SUBMIT, TP-DA=recipient, RP-DA=SMSC)
UE: Send SIP MESSAGE (Content-Type: application/vnd.3gpp.sms, body=RP-DATA)
P-CSCF/I-CSCF/S-CSCF: Forward SIP MESSAGE to the IP-SM-GW
IP-SM-GW/SMSC: Handle SIP MESSAGE and RP-DATA
IP-SM-GW/SMSC: Send SIP 200 OK or SIP 202 Accepted (MESSAGE)
UE: Handle the SIP 2xx response to SIP MESSAGE
```

The SIP MESSAGE uses its own Call-ID so its response cannot be confused with
a voice-dialog response or an RP-ACK delivery. Any SIP 2xx response is
accepted as the SMS transaction result.

### 4.2 SMSC Delivery Report (RP-ACK)

The RP-ACK arrives as a separate inbound SIP MESSAGE and is answered by the
receive handler:

```text
IP-SM-GW/SMSC: Send SIP MESSAGE (application/vnd.3gpp.sms, body=RP-ACK)
P-CSCF/I-CSCF/S-CSCF: Forward SIP MESSAGE to the UE
UE: Handle SIP MESSAGE and accept RP-ACK
UE: Send SIP 200 OK (MESSAGE)
IP-SM-GW/SMSC: Handle SIP 200 OK
```

When a run includes both a call and SMS, the SMS phase starts only after the
call's SIP BYE or SIP CANCEL transaction has completed. The tunnel remains
open afterwards so the independent SIP MESSAGE carrying RP-ACK can be
received and answered.
