# CoreSimRunner

[![Version](https://img.shields.io/badge/version-v1.4.0-blue)](https://github.com/NextCoreAI-Lab/coresimrunner/tree/v1.4.0)
[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-green)](LICENSE)
[![Open5GS supported](https://img.shields.io/badge/Open5GS-supported-orange)](docs/open5gs.md)
[![Free5GC supported](https://img.shields.io/badge/Free5GC-supported-orange)](docs/free5gc.md)

Automated 5G/4G core network testing tool: subscription provisioning,
multi-UE registration, session establishment and VoNR/VoLTE IMS calls —
against **Open5GS** and **Free5GC**.

## Features

- **Subscription management**: concurrent provision / delete / delete-all
- **5G**: multi-UE registration + PDU session establishment (NGAP/NAS over SCTP)
- **4G**: multi-UE attach + EPS bearer establishment (S1AP/NAS over SCTP)
- **Sequential registration** with GTP-U encapsulated NAS
- **VoNR**: IMS SIP REGISTER and INVITE call through the UPF GTP-U tunnel
  (UPF N3 address and TEID learned from the NGAP PDU Session Resource Setup)
- **VoLTE**: the same IMS flow over 4G — IMS PDN activation + SGW-U endpoint
  learned from S1AP E-RAB procedures, P-CSCF discovered via NAS PCO
- **SMS over IMS** (TS 24.341): MO SMS via SIP MESSAGE carrying an RP-DATA PDU
- **Self-contained CLI**: every option passed on the command line — no
  configuration files needed (legacy `.env` support is deprecated)

## Installation

Requires **Python 3.8+**, `git`, and one system library (needed to build
`pysctp` when no matching wheel exists):

```bash
sudo apt-get install libsctp-dev
```

Install the package directly from GitHub:

```bash
pip3 install git+https://github.com/NextCoreAI-Lab/coresimrunner.git@v1.4.0
```

This one command also installs **all Python dependencies automatically**
(`requests`, `pycrate`, `pysctp`, `loguru`, `tqdm`, `pycryptodome`, and
`CryptoMobile`, the latter fetched from GitHub since it is not on PyPI).
The `coresimrunner` command is ready to use right after installation.

## Environment Setup

Reference Docker Compose deployments are maintained in
[NextCoreAI-Lab/5gc-deployments](https://github.com/NextCoreAI-Lab/5gc-deployments).

```bash
git clone https://github.com/NextCoreAI-Lab/5gc-deployments.git
```

> **Before starting Open5GS**, edit the selected deployment's Docker Compose
> `.env` file. For VoNR, set `UPF_ADVERTISE_IP=172.22.0.8` (the `upf`
> container IP); for VoLTE, set `SGWU_ADVERTISE_IP=172.22.0.6` (the `sgwu`
> container IP). The advertised address must be reachable from the simulated
> RAN host.
```bash
# Open5GS 5G + IMS (VoNR)
docker compose -f 5gc-deployments/open5gs/vonr-2.8.1-gamma/sa-vonr-deploy-2.8.1-gamma.yaml up -d

# Open5GS 4G + IMS (VoLTE)
docker compose -f 5gc-deployments/open5gs/volte-2.8.0/4g-volte-deploy.yaml up -d

# Free5GC 5G
docker compose -f 5gc-deployments/free5gc/4.3.0/docker-compose.yaml up -d

# Free5GC 5G + IMS (VoNR)
docker compose -f 5gc-deployments/free5gc/4.3.0-vonr/docker-compose.yaml up -d
```

## Configuration

Every option is a CLI flag; omitted flags fall back to built-in defaults.

> **Deprecation notice**: reading options from `.env` files (including
> `--env-file` and `--profile`) still works for backward compatibility,
> but is **deprecated and will be removed in a future release**. New
> usage should always pass the full parameter set on the command line.

| Option | Description | Example |
|--------|-------------|---------|
| `--core-network` | `free5gc` or `open5gs` | `--core-network open5gs` |
| `--core-address` | Core network IP (WebUI API + AMF/MME SCTP) | `--core-address 192.168.100.11` |
| `--webui-port` | WebUI API port (Open5GS default 9999, Free5GC default 5000) | `--webui-port 9999` |
| `--username`, `--password` | WebUI login credentials | `--username admin --password 1423` |
| `--plmn` | MCC+MNC combined | `--plmn 46009` |
| `--ki`, `--opc` | Subscriber authentication keys (Ki, OPc, hex) | `--ki 12341234123412341234123412340000 --opc 71a121bb69baf3c0cc53fb5038a0131f` |
| `--gnb-address`, `--enb-address` | gNodeB, eNodeB IP | `--gnb-address 192.168.100.10`<br>`--enb-address 192.168.55.9` |
| `--dnn`, `--apn` | Data network name (5G, 4G) | `--dnn internet`<br>`--apn internet` |
| `--slices` | S-NSSAI as JSON (SD is a hex string) | `--slices '{"SST": 1, "SD": "010203"}'` |
| `--enable-ims` | Also provision IMS subscribers to pyHSS; disabled by default | `--enable-ims` |
| `--pyhss-address` | pyHSS REST API address (defaults to the core address) | `--pyhss-address 172.22.0.18` |
| `--pcscf-ip`, `--pcscf-port` | Explicit P-CSCF override (otherwise learned from NGAP/S1AP signalling + NAS PCO) | `--pcscf-ip 172.22.0.21 --pcscf-port 5060` |
| `--smsc`, `--sms-text`, `--sms-dest` | SMS over IMS (SMSC, message text, recipient) | `--smsc 13012345600 --sms-text "Hello IMS" --sms-dest 13012345678` |

The UE identity is a full 15-digit IMSI (`MCC + MNC + MSIN`), always
given on the command line:

| Option | Meaning | Example |
|--------|---------|---------|
| `--start-imsi` | Single UE, or first of a `--count` range | `--start-imsi 460090000000001` |
| `--imsi` | Explicit list (seq-reg, vonr, volte) | `--imsi 460090000000001 460090000000002` |
| `--initial-imsi-index` | Provisioning index, fallback start IMSI | `--initial-imsi-index 1` |

Precedence: `--start-imsi` → `--initial-imsi-index`; the index is
expanded to a full IMSI using `--plmn`, and every value is validated as
a 15-digit IMSI matching the PLMN.

## Usage

| Mode | Description |
|------|-------------|
| `provision` | add, `--delete`, `--delete-all` |
| `ue-test` | 5G registration + PDU sessions |
| `4g-test` | 4G attach + EPS bearers |
| `seq-reg` | GTP-U sequential registration |
| `vonr` | IMS registration, call, SMS |
| `volte` | same IMS flow over 4G S1-U |



```bash
# Add 5 subscriptions to Open5GS (including IMS/pyHSS)
coresimrunner --mode provision --core-network open5gs --count 5 \
        --core-address 192.168.100.11 --webui-port 9999 \
        --username admin --password 1423 \
        --plmn 46009 --initial-imsi-index 1 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f --enable-ims

# Add 5 subscriptions to Free5GC(no ims)
coresimrunner --mode provision --core-network free5gc --count 5 \
        --core-address 192.168.55.211 --webui-port 5000 \
        --username admin --password free5gc \
        --plmn 46009 --initial-imsi-index 1 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f
```
Run `coresimrunner --mode <provision|ue-test|4g-test|seq-reg|vonr|volte>`
with the full parameter set. Copy-pasteable examples for every mode:
[docs/open5gs.md](docs/open5gs.md#common-commands) /
[docs/free5gc.md](docs/free5gc.md#common-commands).

See [Message Flows](docs/message-flows.md) for 5G/4G registration and session
establishment, IMS SIP registration, voice calls, and SMS.

Full option list and descriptions: `coresimrunner --help`.

## License

Copyright (c) 2026 CoreSimRunner Contributors

CoreSimRunner is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.

CoreSimRunner is distributed in the hope that it will be useful, but WITHOUT
ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
CoreSimRunner. If not, see <https://www.gnu.org/licenses/>.

The full license text is in [LICENSE](LICENSE).
