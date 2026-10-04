# CoreSimRunner

Automated 5G/4G core network testing tool: subscription provisioning,
multi-UE registration, session establishment and VoNR IMS calls —
against **Open5GS** and **Free5GC**.

## Features

- **Subscription management**: concurrent provision / delete / delete-all
  (Open5GS WebUI + pyHSS, strict order: ims_subscriber → subscriber → auc → apn)
- **5G**: multi-UE registration + PDU session establishment (NGAP/NAS over SCTP)
- **4G**: multi-UE attach + EPS bearer establishment (S1AP/NAS over SCTP)
- **Sequential registration** with GTP-U encapsulated NAS
- **VoNR**: IMS SIP REGISTER and INVITE call through the UPF GTP-U tunnel
- **SMS over IMS** (TS 24.341): MO SMS via SIP MESSAGE carrying an RP-DATA PDU
- **Simple configuration**: one `.env` file, every key overridable via CLI

## Installation

Requires **Python 3.8+** and `git`.

One prerequisite system library (needed to build `pysctp` when no
matching wheel exists):

```bash
sudo apt-get install libsctp-dev
```

### From GitHub (recommended)

```bash
pip3 install git+https://github.com/hackeryounow/coresimrunner.git@v1.4.0
```

> Use `@<branch>` to pick any branch; the default branch works without it.

### From source

```bash
git clone git@github.com:hackeryounow/coresimrunner.git
cd coresimrunner
pip3 install .
```

> If your `pip` points to Python 3 (`pip --version` shows python 3.x),
> plain `pip install` works just as well — `pip3` / `python3 -m pip`
> only guarantees the right interpreter on multi-Python systems.

A plain install pulls in **all** runtime dependencies (including
`pycrate`, `pysctp` and `CryptoMobile`, the latter fetched straight
from GitHub since it is not on PyPI) — the CLI is fully usable right
after installation, no extras needed.

> `pip install -e .` (editable) is **not** supported — the repo root is
> the package itself. Run `python3 coresim_runner.py ...` from the source
> tree for development instead.
>
> If pip cannot reach GitHub for CryptoMobile, install it manually in a
> temporary directory first (do NOT clone it into this project):
> `cd /tmp && git clone https://github.com/mitshell/CryptoMobile.git && cd CryptoMobile && pip3 install .`

## Configuration

All settings live in one `.env` file. After installing from GitHub create
one from the bundled template:

```bash
cp $(python3 -c "import coresimrunner, os; print(os.path.dirname(coresimrunner.__file__))")/.env.example .env
```

Edit the keys for your environment:

| Key | Description |
|----|----|
| `CORE_ADDRESS` | Core network IP (WebUI API + AMF/MME SCTP) |
| `WEBUI_PORT` | WebUI API port (Open5GS default 9999) |
| `PLMN` | MCC+MNC combined, e.g. `46009` |
| `PERMANENT_KEY` / `OPC_VALUE` | Subscriber authentication keys |
| `USERNAME` / `PASSWORD` | WebUI login credentials |
| `GNB_ADDRESS` / `ENB_ADDRESS` | gNodeB / eNodeB IP |
| `DNN` / `APN` | Data network name (5G / 4G) |
| `ENABLE_IMS` | `true` = also provision IMS subscribers to pyHSS |
| `UPF_IP` / `PCSCF_IP` / `PCSCF_PORT` | VoNR IMS settings |
| `SMSC_ADDR` / `SMS_TEXT` / `SMS_DEST` | SMS over IMS (SMSC, message text, recipient) |

See `.env.example` for the complete list. Every key can also be set on
the command line (CLI always wins) — run `coresimrunner --help` for the mapping.

Use a different `.env` per run:

```bash
coresimrunner --env-file /path/to/my.env --mode ue-test --core-network open5gs
```

## Usage

After installation the `coresimrunner` command runs from any directory
(no `python3` prefix needed).

```bash
# Provision 5 subscriptions (Open5GS WebUI + pyHSS when ENABLE_IMS=true)
coresimrunner --mode provision --count 5 --core-network open5gs

# Delete 5 subscriptions
coresimrunner --mode provision --count 5 --core-network open5gs --delete

# Delete EVERYTHING: pyHSS (ims_subscriber -> subscriber -> auc -> apn),
# then all Open5GS WebUI subscribers — ignores --count
coresimrunner --mode provision --delete-all --core-network open5gs

# 5G: register multiple UEs + establish PDU sessions
coresimrunner --mode ue-test --count 10 --core-network open5gs

# 4G: attach multiple UEs + establish EPS bearers
coresimrunner --mode 4g-test --count 10 --core-network open5gs

# Sequential 2-round registration with GTP-U encapsulation
coresimrunner --mode seq-reg --imsi 460090000000001 460090000000002 --core-network open5gs

# VoNR: 5G registration + IMS PDU + SIP REGISTER + INVITE call
coresimrunner --mode vonr --imsi 460090000000001 --core-network open5gs

# SMS over IMS: register, then send an MO SMS (no voice call)
coresimrunner --mode vonr --skip-call --imsi 460090000000001 \
        --smsc 13012345600 --sms-text "Hello IMS" --sms-dest 13012345678
```

Override anything on the command line:

```bash
coresimrunner --mode provision --count 5 --core-network open5gs \
        --core-address 192.168.100.11 --webui-port 9999 \
        --username admin --password 1423 --no-ims
```

Full option list and descriptions: `coresimrunner --help`.

### Complete examples (all options explicit)

The quick examples above read credentials and endpoints from `.env`. These spell
**everything** out on the command line — PLMN, Ki, OPc, the RAN/core addresses,
and (for VoNR dialing) the P-CSCF, UPF and phone numbers. Values match the
`.env.example` defaults (PLMN `46009`, Ki `1234…0000`, OPc `71a1…131f`).

```bash
# Provision 5 subscriptions (Open5GS WebUI + pyHSS when --enable-ims)
coresimrunner --mode provision --core-network open5gs --count 5 \
        --plmn 46009 --initial-imsi-index 1 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --dnn internet --enable-ims \
        --core-address 192.168.100.11 --webui-port 9999 \
        --username admin --password 1423

# 5G: register 3 UEs + establish PDU sessions
coresimrunner --mode ue-test --core-network open5gs --count 3 \
        --plmn 46009 --start-imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --dnn internet --tac 000001

# 4G: attach 3 UEs + establish EPS bearers
coresimrunner --mode 4g-test --core-network open5gs --count 3 \
        --plmn 46009 --start-imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --enb-address 192.168.100.10 --core-address 192.168.100.11 \
        --apn internet --tac 000001 --imeisv 4370816125816151

# Sequential 2-round registration over GTP-U
coresimrunner --mode seq-reg --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 460090000000002 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --gtpu-port 2152

# VoNR dialing: 5G reg + IMS PDU + SIP REGISTER + INVITE call (P-CSCF explicit)
coresimrunner --mode vonr --core-network open5gs \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --upf-ip 172.22.0.8 --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --caller-phone 13012345679 --callee-phone 13012345678

# VoNR + SMS over IMS: REGISTER, then send an MO SMS (no voice call)
coresimrunner --mode vonr --core-network open5gs --skip-call \
        --plmn 46009 --imsi 460090000000001 \
        --ki 12341234123412341234123412340000 \
        --opc 71a121bb69baf3c0cc53fb5038a0131f \
        --gnb-address 192.168.100.10 --core-address 192.168.100.11 \
        --upf-ip 172.22.0.8 --pcscf-ip 172.22.0.21 --pcscf-port 5060 \
        --smsc 13012345600 --sms-text "Hello IMS" --sms-dest 13012345678
```

`--ims-domain` is auto-derived from `--plmn` when omitted; set it only for a
non-standard home domain. Every option above can equally live in `.env`.

### IMSI configuration (`.env` or command line)

The UE identity is a **full 15-digit IMSI** (`MCC + MNC + MSIN`). It can be set
either in `.env` or on the command line — the two ways are symmetric, and the
command line always takes precedence:

| Purpose | `.env` key | Command line |
|---------|-----------|--------------|
| Starting IMSI (single UE, or first of a range) | `START_IMSI=460090000000001` | `--start-imsi 460090000000001` |
| Explicit IMSI list (seq-reg / vonr) | derived from `START_IMSI` + `DEFAULT_SUBSCRIPTION_COUNT` | `--imsi 460090000000001 460090000000002` |
| Provisioning index / fallback start IMSI | `INITIAL_IMSI_INDEX=1` | `--initial-imsi-index 1` |

Precedence for UE tests: `--start-imsi` (CLI) → `START_IMSI` (`.env`) →
`INITIAL_IMSI_INDEX` (expanded to a full IMSI using `PLMN`). Every value is
validated as a 15-digit IMSI matching the `PLMN`.

```bash
# A) Configure purely from .env  (START_IMSI=460090000000001, PLMN=46009)
coresimrunner --mode ue-test --count 3 --core-network open5gs

# B) Override the .env IMSI on the command line
coresimrunner --mode ue-test --count 3 --core-network open5gs \
        --start-imsi 460090000000005

# C) Explicit IMSI list for seq-reg (no .env IMSI needed)
coresimrunner --mode seq-reg --core-network open5gs \
        --imsi 460090000000001 460090000000002

# D) VoNR for a single IMSI given on the command line
coresimrunner --mode vonr --core-network open5gs --imsi 460090000000001
```

### SMS over IMS (TS 24.341)

SMS is an add-on to `--mode vonr`: after IMS registration the tool encodes an
RP-DATA PDU (SMS-SUBMIT, TS 24.011 / TS 23.040) and sends it in a SIP
`MESSAGE` request with `Content-Type: application/vnd.3gpp.sms`, addressed to
the IP-SM-GW (SMSC) through the same GTP-U tunnel.

| Option / key | Meaning |
|----|----|
| `--sms-text` / `SMS_TEXT` | Message body (GSM 7-bit). Setting it enables the SMS phase |
| `--smsc` / `SMSC_ADDR` | SMSC / IP-SM-GW: a number, or a full `sip:`/`tel:` URI. Must match your IMS core |
| `--sms-dest` / `SMS_DEST` | Recipient number (TP-DA); defaults to `--callee-phone` |

Combine with `--skip-call` to register + send SMS without a voice call.
Verify on the wire with:
`tshark -i <iface> -Y 'sip.CSeq.method=="MESSAGE"'`.

## Project Layout

The repository root **is** the `coresimrunner` package — only files
required for installation (plus `.env` / `.env.example`) live at the
top level. Everything else is grouped under `extras/`:

```
core_network/  integration/  ims/  config/    # package code + templates
coresim_runner.py  config_loader.py  ...      # package modules
setup.py  requirements.txt  README.md         # installation files
.env  .env.example                            # configuration
extras/
├── tests/                  # unit tests
├── scripts/                # helper scripts
├── pcaps/                  # sample packet captures
├── ueransim_config/        # UERANSIM gNB/UE reference configs
└── cscf_vulnerabilities/   # CSCF security research PoCs
```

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


