# Open5GS Guide

CoreSimRunner manages Open5GS subscriptions through the **WebUI REST API**
and drives registration directly over **NGAP/SCTP** (5G, AMF) or
**S1AP/SCTP** (4G, MME), syncing subscriptions to **pyHSS** when IMS is
enabled. This document covers Open5GS-specific configuration and
behavior; for generic installation, configuration keys and CLI rules see
[README](../README.md).

## Common Commands

```bash
# Provision 5 subscriptions (also written to pyHSS)
coresimrunner --mode provision --core-network open5gs --count 5 \
        --core-address 192.168.100.11 --webui-port 9999 \
        --username admin --password 1423 \
        --plmn 46009 --initial-imsi-index 1 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f --enable-ims

# Delete 5 subscriptions (pyHSS first, then WebUI; same range as provisioned)
coresimrunner --mode provision --core-network open5gs --count 5 --delete \
        --core-address 192.168.100.11 --webui-port 9999 \
        --username admin --password 1423 --enable-ims

# Delete ALL subscription data (entire pyHSS + entire WebUI)
coresimrunner --mode provision --core-network open5gs --delete-all \
        --core-address 192.168.100.11 --webui-port 9999 \
        --username admin --password 1423 --enable-ims

# 5G: 10 concurrent UEs, registration + PDU sessions
coresimrunner --mode ue-test --core-network open5gs --count 10 \
        --plmn 46009 --start-imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --dnn internet --tac 000001

# 4G: 10 concurrent UEs, attach + EPS bearers
coresimrunner --mode 4g-test --core-network open5gs --count 10 \
        --plmn 46009 --start-imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --enb-address 192.168.55.9 --core-address 192.168.55.53 \
        --apn internet --tac 000001 --imeisv 4370816125816151

# Sequential 2-round registration with GTP-U encapsulation
coresimrunner --mode seq-reg --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 460090000000002 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --gtpu-port 2152

# Full VoNR dialing example (every parameter explicit; the IMS UPF is
# learned from NGAP and cannot be supplied statically)
coresimrunner --mode vonr --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --caller-phone 13012345679 --callee-phone 13012345678

# Full VoLTE dialing example (every parameter explicit; the SGW-U endpoint
# is learned from S1AP E-RAB procedures and the P-CSCF from NAS PCO unless
# --pcscf-ip is given as an explicit override)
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

## API Interfaces

### Open5GS WebUI

For Open5GS, `--core-address` identifies both the WebUI host (`http://<CORE_ADDRESS>:<WEBUI_PORT>`, with defaults `--webui-port 9999`, `--username admin`, and `--password 1423`) and the AMF/MME host (NGAP port 38412 or S1AP port 36412, with the latter configurable via `--mme-port`).

The WebUI uses CSRF + session authentication (handled automatically by
`core_network/open5gs_impl.py`):

1. `GET /api/auth/csrf` fetches the `csrfToken`
2. `POST /api/auth/login` logs in
3. `GET /api/auth/session` fetches the `authToken`; subsequent requests
   carry `Authorization: Bearer <authToken>` and `X-Csrf-Token`

Each subscription is created with `POST /api/db/Subscriber` (201 on success).

### pyHSS (IMS)

Open5GS itself has no IMS. Adding `--enable-ims` while provisioning
writes each subscriber to **pyHSS** as well, which provides the home
subscriber data for SIP registration, VoNR/VoLTE calls and SMS. Without
the flag the subscription is data-only.

- API: `http://<PYHSS_ADDRESS>:8080` (defaults to the core address;
  `--pyhss-address` overrides the host, the port via the legacy `PYHSS_PORT`
  key)
- `--enable-ims`: enable pyHSS provisioning (disabled by default)

Inside pyHSS each user is written in the order **APN → AuC → Subscriber →
IMS Subscriber** (enforced inside `provision_ims_subscriber`).

## Subscription Data

- Template file: `config/open5gs__subscription_template.json`
  (the template path is currently only configurable via the legacy
  `.env` key `OPEN5GS_SUBSCRIPTION_TEMPLATE`)
- **Automatic MSISDN generation**: takes the common prefix of the
  template's `msisdn` list and replaces the trailing digits with the
  zero-padded IMSI index, e.g. template `13300000001`, index 42 →
  `13300000042`, so every subscription gets a unique MSISDN

## Deletion Order

Deletion strictly follows the foreign-key dependency order; any failure
is logged as a warning but does not abort the remaining steps:

1. pyHSS `ims_subscriber`
2. pyHSS `subscriber`
3. pyHSS `auc`
4. pyHSS `apn`
5. Open5GS WebUI subscriber

`--delete-all` (Open5GS only) empties the entire pyHSS in the order
above, then deletes every WebUI subscriber, ignoring `--count`.

## VoNR/VoLTE Deployment Notes (GTP-U user plane)

The `vonr` mode learns the UPF N3 endpoint from NGAP PDU Session Resource
Setup. The `volte` mode learns the SGW-U S1-U endpoint from S1AP E-RAB
procedures and the P-CSCF from the NAS PCO.

Symptom map (each observed during bring-up of the reference
deployment):

| Symptom | Root cause |
|---------|-----------|
| `GTP-U recv: inbound SIP/UDP REGISTER ...` shows our own outgoing packet | UPF/SGW-U advertises the host IP while host port 2152 has no UPF/SGW-U behind it |
| REGISTER reaches P-CSCF (tcpdump) but no 401 ever returns | P-CSCF container lost its UE-subnet return route; re-add inside pcscf: `ip route add 172.28.0.0/16 via <UPF_IP>` and `172.29.0.0/16 via <UPF_IP>` |
| ICMP port-unreachable (type 3 code 3) arrives over GTP-U after REGISTER | P-CSCF not listening on 5060 (Kamailio never started) |
| Attach OK, E-RAB=6 setup seen, but IMS PDN times out with `ims_pdn=False` | The ESM NAS rides inside each E-RAB item of `E-RABSetupRequest` (TS 36.413), not as a top-level IE; handled by the current UE code |
