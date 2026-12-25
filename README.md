# CoreSimRunner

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

## Documentation

| Document | Contents |
|----------|----------|
| [docs/free5gc.md](docs/free5gc.md) | Free5GC webconsole API, credentials, template, supported modes |
| [docs/open5gs.md](docs/open5gs.md) | Open5GS WebUI, pyHSS IMS provisioning, delete-all order, 4G/EPC |
| [docs/sip-registration.md](docs/sip-registration.md) | VoNR / VoLTE / IMS SIP registration flow, phase by phase |
| [docs/sms-over-ims.md](docs/sms-over-ims.md) | Sending an MO SMS over IMS (prerequisites, encoding, verification) |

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

## Configuration

The standard way to run CoreSimRunner is a **full-parameter command line**:
every option is a CLI flag. The per-core guides spell everything out;
omitted flags fall back to built-in defaults.

> **Deprecation notice**: reading options from `.env` files (including
> `--env-file` and `--profile`) still works for backward compatibility,
> but is **deprecated and will be removed in a future release**. New
> usage should always pass the full parameter set on the command line.

| Option | Description |
|----|----|
| `--core-address` | Core network IP (WebUI API + AMF/MME SCTP) |
| `--webui-port` | WebUI API port (Open5GS default 9999, Free5GC default 5000) |
| `--plmn` | MCC+MNC combined, e.g. `46009` |
| `--ki` / `--opc` | Subscriber authentication keys (Ki / OPc, hex) |
| `--username` / `--password` | WebUI login credentials |
| `--gnb-address` / `--enb-address` | gNodeB / eNodeB IP |
| `--dnn` / `--apn` | Data network name (5G / 4G) |
| `--core-network` | `free5gc` or `open5gs` |
| `--enable-ims` / `--no-ims` | Also provision IMS subscribers to pyHSS (Open5GS) |
| `--pcscf-ip` / `--pcscf-port` | Explicit P-CSCF override (otherwise learned from NGAP/S1AP signalling + NAS PCO) |
| `--ims-apn` | IMS data network name (VoLTE PDN, default `ims`) |
| `--smsc` / `--sms-text` / `--sms-dest` | SMS over IMS (SMSC, message text, recipient) |

Full option list and descriptions: `coresimrunner --help`.

## Usage

After installation the `coresimrunner` command runs from any directory
(no `python3` prefix needed). Every option is a CLI flag; the standard
invocation passes the **complete parameter set** on the command line.

### Modes

| Mode | What it does |
|------|--------------|
| `provision` | Provision / delete / delete-all subscriptions in the core's user database (WebUI/Webconsole, plus pyHSS when IMS is enabled) |
| `ue-test` | 5G: multi-UE concurrent NAS registration + PDU session establishment |
| `4g-test` | 4G: multi-UE concurrent attach + EPS bearer establishment |
| `seq-reg` | Sequential 2-round registration: round 1 registers each UE and captures IP + TEID, round 2 sends GTP-U encapsulated NAS and re-registers |
| `vonr` | Single-UE VoNR session: 5G registration + IMS PDU session + SIP REGISTER, then optionally a voice call (INVITE) and/or an MO SMS — see [docs/sip-registration.md](docs/sip-registration.md) and [docs/sms-over-ims.md](docs/sms-over-ims.md) |
| `volte` | Single-UE VoLTE session: 4G attach + IMS PDN activation + SIP REGISTER over S1-U, then optionally a call and/or an MO SMS — the SGW-U endpoint is learned from S1AP and the P-CSCF from NAS PCO |

The UE identity is a full 15-digit IMSI (`MCC + MNC + MSIN`) given on
the command line: `--start-imsi` (single UE / first of a range), `--imsi`
(explicit list for seq-reg/vonr/volte), or `--initial-imsi-index`
(fallback). Precedence: `--start-imsi` → `--initial-imsi-index`; the
index is expanded to a full IMSI using `--plmn`, and every value is
validated as a 15-digit IMSI matching the PLMN. `--ims-domain` is
auto-derived from `--plmn` when omitted.

Complete, copy-pasteable **full-parameter examples for every mode** live
in the per-core guides:

- **Open5GS**: [docs/open5gs.md](docs/open5gs.md#common-commands)
  (WebUI + pyHSS, 5G and 4G)
- **Free5GC**: [docs/free5gc.md](docs/free5gc.md#common-commands)
  (Webconsole, 5G + IMS VoNR)

Full option list and descriptions: `coresimrunner --help`.

## Project Layout

The repository root **is** the `coresimrunner` package — only files
required for installation live at the top level. Tests live in the
top-level `tests/` tree:

```
 core_network/  integration/  ims/  config/    # package code + templates
 coresim_runner.py  config_loader.py  ...      # package modules
 setup.py  requirements.txt  README.md         # installation files
 docs/                                         # per-core + IMS flow documentation
tests/
├── unit/               # unit tests (no live deployment needed)
└── functional/         # end-to-end tests against a running deployment
 .env  .env.example                            # legacy configuration (deprecated)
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
