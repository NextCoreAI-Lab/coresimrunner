# Free5GC Guide

CoreSimRunner manages Free5GC subscriptions through the **Webconsole REST
API** and drives 5G registration directly over **NGAP/SCTP**. This document
covers Free5GC-specific configuration and behavior; for generic
installation, configuration keys and CLI rules see [README](../README.md).

## Connection Parameters

| Item | Default | Notes |
|------|---------|-------|
| Webconsole API | `http://<CORE_ADDRESS>:<WEBUI_PORT>/api` | `CORE_ADDRESS` doubles as the AMF NGAP address |
| Webconsole port | **5000** | Set explicitly with `--webui-port` (the built-in fallback is 9999, the Open5GS port, so Free5GC requires an explicit `5000`) |
| Username / password | `admin` / `free5gc` | `--username` / `--password`; the in-code default password is `free5gc` |

```bash
# Full-parameter invocation against Free5GC
coresimrunner --core-network free5gc \
        --core-address 192.168.55.211 --webui-port 5000 \
        --username admin --password free5gc \
        --plmn 46009 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f
```

> Legacy `.env` files still work but are deprecated and will be removed —
> always use full-parameter invocations as above.

## Authentication

Unlike Open5GS (CSRF + session), the Free5GC Webconsole uses a JWT-style
access token:

1. `POST /api/login` exchanges credentials for an `access_token`
2. Every subsequent request carries a `token: <access_token>` header

All of this is handled automatically by
`core_network/free5gc_impl.py`.

## Subscription Data

- Template file: `config/free5gc_subscription_template.json`
  (the template path is currently only configurable via the legacy
  `.env` key `FREE5GC_SUBSCRIPTION_TEMPLATE`)
- Per subscription: `POST /api/subscriber/imsi-<IMSI>/<PLMN>` submits a
  copy of the template with `ueId` / `plmnID` filled in for the current
  IMSI/PLMN, and a unique `gpsis` value `msisdn-09<index>` to avoid
  conflicts between subscriptions
- The full 15-digit IMSI is composed from `PLMN` + `INITIAL_IMSI_INDEX`
  (TS 23.003; the MSIN width is derived from the MNC length)

## Supported Modes

| Mode | Support |
|------|---------|
| `provision` (add/delete subscriptions) | Supported |
| `ue-test` (5G registration + PDU sessions) | Supported |
| `seq-reg` (GTP-U sequential registration) | Supported |
| `vonr` (IMS registration / call / SMS) | Supported (requires an external IMS core, e.g. Kamailio + pyHSS, with subscription data and Ki/OPc matching) |
| `4g-test` (4G attach) | **Not supported** — Free5GC has no EPC/MME; use Open5GS for 4G |

> `--delete-all` is only implemented for Open5GS; for Free5GC delete
> subscriptions with `--mode provision --count N --delete`.

## Known Free5GC AMF Differences

`integration/integrated_ue.py` and `integration/integrated_gnb.py` carry
several compatibility workarounds for the Free5GC AMF — useful reference
if you hit similar behavioral differences (Open5GS behaves differently
in every one of these points):

- Free5GC delivers **Service Accept** inside `DownlinkNASTransport`
  instead of the Open5GS-style `InitialContextSetupRequest`
- On session release Free5GC sends the release command in a
  `DownlinkNASTransport` (DL NAS Transport) instead of
  `PDUSessionResourceReleaseCommand`
- The **PDU Session Establishment Accept** is delivered inside a second
  `InitialContextSetupRequest` (with a `PDUSessionResourceSetupListCxtReq`
  IE instead of the SUReq variant). The UE must answer with an
  InitialContextSetupResponse that carries a
  `PDUSessionResourceSetupListCxtRes` IE (**protocol IE id 72**) holding
  the gNB DL transport address / TEID — otherwise the SMF never learns
  the AN side, installs no downlink FAR, and all downlink SIP stays
  stuck in the UPF
- After the AMF releases the N2 association (it does so right after
  every ICS response when no PDU session is active), any further UL NAS
  must first go through a **Service Request in an InitialUEMessage**
  (TS 23.502 CM-IDLE service request). The AMF pages the UE with the
  5G-S-TMSI when the N1N2 message loses that race
- The **Service Request MACI** is verified against the UL NAS sequence
  number, so the request must carry the current UL Count Seqn
- After a Paging-triggered Service Request the AMF answers with a bare
  **Service Accept** (DownlinkNASTransport) and never pushes the pending
  PDU Accept via ICS. Re-sending the establishment request is judged
  **"Duplicated PDU session ID"**: the AMF answers with a
  `PDUSessionResourceReleaseCommand` (proc 28, whose 5GSM NAS this is the
  only place it appears) and locally releases the SM context. The UE must
  answer Release Response + Release Complete and re-establish the session
  from scratch, which then follows the clean connected path
- After the N2 release the SMF tears down the N4 session (PDR/FAR) within
  ~20 ms, so any **N3 GTP-U packet sent afterwards is silently dropped by
  the UPF** — a GTP-U encapsulated registration (seq-reg round 2) cannot
  survive the CN-IDLE transition; the runner detects this via an
  NGSetupResponse liveness check and skips the round with a precise cause
  (Open5GS keeps the N4 session and runs the round fully)

## IMS Deployment Note

When the IMS core (Kamailio P/I/S-CSCF) runs in a Docker network
different from the Free5GC user plane (`privnet`), inter-network
traffic is dropped by the Docker isolation rules. Verify that the UPF
can reach the P-CSCF and that return traffic to the UE IMS pool is
routed and not masqueraded; otherwise the SIP 401 never reaches the UE
(the REGISTER goes out but no answer comes back).

## IMSI Selection

The UE identity is a **full 15-digit IMSI** (`MCC + MNC + MSIN`), always
given on the command line:

| Purpose | Command line |
|---------|--------------|
| Starting IMSI (single UE, or first of a range) | `--start-imsi 460090000000001` |
| Explicit IMSI list (seq-reg / vonr) | `--imsi 460090000000001 460090000000002` |
| Provisioning index / fallback start IMSI | `--initial-imsi-index 1` |

Precedence for UE tests: `--start-imsi` → `--initial-imsi-index`
(expanded to a full IMSI using `--plmn`). Every value is validated as a
15-digit IMSI matching the PLMN.

## Common Commands

```bash
# Provision 5 subscriptions
coresimrunner --mode provision --core-network free5gc --count 5 \
        --core-address 192.168.55.211 --webui-port 5000 \
        --username admin --password free5gc \
        --plmn 46009 --initial-imsi-index 1 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f

# Delete 5 subscriptions (same range as provisioned)
coresimrunner --mode provision --core-network free5gc --count 5 --delete \
        --core-address 192.168.55.211 --webui-port 5000 \
        --username admin --password free5gc \
        --plmn 46009 --initial-imsi-index 1

# 10 concurrent UEs: 5G registration + PDU sessions
coresimrunner --mode ue-test --core-network free5gc --count 10 \
        --plmn 46009 --start-imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.55.9 --core-address 192.168.55.211 \
        --dnn internet --tac 000001

# Sequential 2-round registration with GTP-U encapsulation
coresimrunner --mode seq-reg --core-network free5gc \
        --plmn 46009 --imsi 460090000000001 460090000000002 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.55.9 --core-address 192.168.55.211 \
        --gtpu-port 2152

# VoNR (external IMS core required): 5G registration + IMS PDU +
# SIP REGISTER + INVITE call
# See also sip-registration.md and sms-over-ims.md
coresimrunner --mode vonr --core-network free5gc \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.55.9 --core-address 192.168.55.211 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --caller-phone 13012345679 --callee-phone 13012345678

# VoNR IMS registration only (verified end-to-end against Free5GC 4.3.0 +
# a Kamailio IMS core: REGISTER -> 401 -> AKAv1-MD5 -> 200 OK). Every
# outbound SIP message is printed to the log as "SIP TX -->"
coresimrunner --mode vonr --skip-call --core-network free5gc \
        --plmn 46009 --imsi 460090000000001 \
        --ki 465B5CE8B199B49FAA5F0A2EE238A6BC \
        --opc E8ED289DEBA952E4283B54E88E6183CA \
        --gnb-address 192.168.55.9 --core-address 192.168.55.211 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060

# Same as above plus an MO SMS over IMS (TS 24.341)
coresimrunner --mode vonr --skip-call --core-network free5gc \
        --plmn 46009 --imsi 460090000000001 \
        --ki 465B5CE8B199B49FAA5F0A2EE238A6BC \
        --opc E8ED289DEBA952E4283B54E88E6183CA \
        --gnb-address 192.168.55.9 --core-address 192.168.55.211 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --smsc 13012345600 --sms-text "free5gc SMS over IMS"
```
