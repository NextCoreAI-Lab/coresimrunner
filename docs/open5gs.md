# Open5GS Guide

CoreSimRunner manages Open5GS subscriptions through the **WebUI REST API**
and drives registration directly over **NGAP/SCTP** (5G, AMF) or
**S1AP/SCTP** (4G, MME), syncing subscriptions to **pyHSS** when IMS is
enabled. This document covers Open5GS-specific configuration and
behavior; for generic installation, configuration keys and CLI rules see
[README](../README.md). VoNR and VoLTE sessions never take a static
UPF/SGW-U address: the user-plane endpoint is learned from the control
plane (NGAP on 5G, S1AP on 4G) and the P-CSCF from NAS PCO unless
explicitly overridden.

## Connection Parameters

| Item | Default | Notes |
|------|---------|-------|
| WebUI address | `http://<CORE_ADDRESS>:<WEBUI_PORT>` | `CORE_ADDRESS` doubles as the AMF address (NGAP, port 38412) / MME address (S1AP, port 36412, changeable via `--mme-port`) |
| WebUI port | **9999** | `--webui-port` |
| Username / password | `admin` / `1423` | `--username` / `--password` (same as the Open5GS WebUI defaults) |

```bash
# Full-parameter invocation against Open5GS
coresimrunner --core-network open5gs \
        --core-address 192.168.100.11 --webui-port 9999 \
        --username admin --password 1423 \
        --plmn 46009 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f
```

> Legacy `.env` files (keys such as `CORE_ADDRESS` / `WEBUI_PORT` /
> `USERNAME` / `PASSWORD`) still work but are deprecated and will be
> removed — always use full-parameter invocations as above.

## Authentication

The Open5GS WebUI uses CSRF + session authentication (handled
automatically by `core_network/open5gs_impl.py`):

1. `GET /api/auth/csrf` fetches the `csrfToken`
2. `POST /api/auth/login` logs in
3. `GET /api/auth/session` fetches the `authToken`; subsequent requests
   carry `Authorization: Bearer <authToken>` and `X-Csrf-Token`

## Subscription Data

- Template file: `config/open5gs__subscription_template.json`
  (the template path is currently only configurable via the legacy
  `.env` key `OPEN5GS_SUBSCRIPTION_TEMPLATE`)
- Per subscription: `POST /api/db/Subscriber` (201 on success)
- **Automatic MSISDN generation**: takes the common prefix of the
  template's `msisdn` list and replaces the trailing digits with the
  zero-padded IMSI index, e.g. template `13300000001`, index 42 →
  `13300000042`, so every subscription gets a unique MSISDN

## IMS Integration (pyHSS)

Open5GS itself has no IMS. Adding `--enable-ims` while provisioning
writes each subscriber to **pyHSS** as well, which provides the home
subscriber data for SIP registration
([sip-registration.md](sip-registration.md)), VoNR/VoLTE calls and
[SMS](sms-over-ims.md). Without the flag the subscription is data-only.

| Setting | Notes |
|---------|-------|
| `--enable-ims` / `--no-ims` | Enable / disable pyHSS provisioning (default off) |
| pyHSS API | `http://<CORE_ADDRESS>:8080` (port 8080; currently only changeable via the legacy `PYHSS_PORT` key) |
| `--ki` / `--opc` | Must match the core network side, otherwise IMS AKA authentication fails |

Inside pyHSS each user is written in the order **APN → AuC → Subscriber →
IMS Subscriber** (enforced inside `provision_ims_subscriber`).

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

## Supported Modes

| Mode | Support |
|------|---------|
| `provision` (add/delete/`--delete-all`) | Supported |
| `ue-test` (5G registration + PDU sessions) | Supported |
| `4g-test` (4G attach + EPS bearers) | Supported (against Open5GS MME) |
| `seq-reg` (GTP-U sequential registration) | Supported |
| `vonr` (IMS registration / call / SMS) | Supported (requires `--enable-ims` at provision time plus an IMS core: pyHSS + P-CSCF/S-CSCF etc.) |
| `volte` (same IMS flow over 4G S1-U) | Supported (same IMS prerequisites; MME + SGW-U paths must exist) |

## VoLTE Deployment Notes (4G S1-U user plane)

The `volte` mode learns the SGW-U S1-U endpoint from S1AP E-RAB
procedures and the P-CSCF from the NAS PCO. For the learned user-plane
path to actually carry SIP, the deployment must satisfy the following
prerequisites; each includes a verification command. All three were
confirmed against a live 21-container Open5GS 2.8.0 VoLTE deployment.

1. **SGW-U advertise address must be reachable from the eNB host.**
   S1AP carries the SGW-U address configured via `SGWU_ADVERTISE_IP`.
   When the eNB simulator runs on the docker host, prefer advertising
   the SGW-U container IP (routed directly over the docker bridge).
   Publishing `2152/udp` to the host (`ports: ["2152:2152/udp"]`)
   also works, but binds `docker-proxy` on host port 2152, which
   collides with the eNB's own GTP-U listener on the same host and
   hijacks downlink packets back into the container.

   ```bash
   # .env
   SGWU_ADVERTISE_IP=172.22.0.6   # the sgwu container IP
   docker compose -f 4g-volte-deploy.yaml up -d sgwu sgwc
   docker exec sgwu netstat -ulnp | grep 2152   # must listen on the container IP
   ```

2. **UE subnets must be routed toward the UPF on the docker host.** UE
   IPs come from the SMF pools (`internet`, `ims`); the P-CSCF replies
   to the UE IP via the host, which needs explicit routes. Without them
   the REGISTER reaches P-CSCF but the 401 response is silently lost:

   ```bash
   ip route add 172.28.0.0/16 via <UPF_IP>   # internet pool (see smf.yaml)
   ip route add 172.29.0.0/16 via <UPF_IP>   # ims pool (see smf.yaml)
   ip route | grep 172.29                    # verify
   ```

3. **Kamailio images must self-start.** Generic `docker_kamailio` tags
   (e.g. `v6.1.3`) expect per-component config bind-mounts under `/mnt`
   and stay idle (`sleep infinity`) without them; the `*-embedded`
   tags ship the configs and start Kamailio at boot. Verify each CSCF
   really listens before running the volte mode:

   ```bash
   docker top pcscf | grep -c kamailio              # must be > 0
   docker exec pcscf netstat -ulnp | grep 5060      # must list 5060/udp
   python3 -c "import socket;socket.create_connection(('<PYHSS_IP>',3875),3).close()"  # S-CSCF Cx path
   ```

Symptom map (each observed during bring-up of the reference
deployment):

| Symptom | Root cause |
|---------|-----------|
| `GTP-U recv: inbound SIP/UDP REGISTER ...` shows our own outgoing packet | SGW-U advertises the host IP while host port 2152 has no SGW-U behind it |
| REGISTER reaches P-CSCF (tcpdump) but no 401 ever returns | UE subnet missing a host route toward the UPF |
| ICMP port-unreachable (type 3 code 3) arrives over GTP-U after REGISTER | P-CSCF not listening on 5060 (Kamailio never started) |
| Attach OK, E-RAB=6 setup seen, but IMS PDN times out with `ims_pdn=False` | The ESM NAS rides inside each E-RAB item of `E-RABSetupRequest` (TS 36.413), not as a top-level IE; handled by the current UE code |

## IMSI Selection

The UE identity is a **full 15-digit IMSI** (`MCC + MNC + MSIN`), always
given on the command line:

| Purpose | Command line |
|---------|--------------|
| Starting IMSI (single UE, or first of a range) | `--start-imsi 460090000000001` |
| Explicit IMSI list (seq-reg / vonr / volte) | `--imsi 460090000000001 460090000000002` |
| Provisioning index / fallback start IMSI | `--initial-imsi-index 1` |

Precedence for UE tests: `--start-imsi` → `--initial-imsi-index`
(expanded to a full IMSI using `--plmn`). Every value is validated as a
15-digit IMSI matching the PLMN.

```bash
# Range of 3 UEs starting at an explicit IMSI
coresimrunner --mode ue-test --core-network open5gs --count 3 \
        --plmn 46009 --start-imsi 460090000000005 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --dnn internet --tac 000001

# Explicit IMSI list for seq-reg
coresimrunner --mode seq-reg --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 460090000000002 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11
```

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
