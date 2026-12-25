"""Deployment discovery and per-core parameters for the functional tests.

The functional tests run the real CLI against a live Docker deployment.
Discovery is based on the running containers:

- the AMF container image tells which 5G core (Free5GC / Open5GS) is up
- the P-CSCF container tells whether the IMS core is reachable
- the MME container tells whether an EPC (4G) is available

Every deployment parameter can be overridden through environment
variables so the suite adapts to other lab setups without code changes.
All defaults match the reference deployment this suite was verified
against (Free5GC v4.3.0 + Kamailio IMS, and Open5GS master).
"""

import os
import shutil
import subprocess

# ---------------------------------------------------------------------------
# Deployment parameter defaults (per core network type)
# ---------------------------------------------------------------------------

CORE_PARAMS = {
    'free5gc': {
        'core_address': '10.100.200.16',
        # The Free5GC Webconsole runs in its own container, which is not the
        # AMF address; override with CORESIM_FREE5GC_WEBUI_ADDRESS when the
        # deployment publishes port 5000 on the host instead.
        'webui_address': '10.100.200.2',
        'gnb_address': '10.100.200.1',
        'webui_port': '5000',
        'username': 'admin',
        'password': 'free5gc',
        'plmn': '46009',
        'ki': '465B5CE8B199B49FAA5F0A2EE238A6BC',
        'opc': 'E8ED289DEBA952E4283B54E88E6183CA',
        'dnn': 'internet',
        # Free5GC's AMF advertises the default slice sst=1 with SD 010203.
        'slices': '{"SST": 1, "SD": "010203"}',
        'tac': '000001',
        'pcscf_ip': '172.22.0.21',
        'pcscf_port': '5060',
    },
    'open5gs': {
        # sa-vonr deployment on the shared imsnet bridge (172.22.0.0/24);
        # the AMF NGAP port 38412 is reachable directly on the container IP.
        'core_address': '172.22.0.10',
        # The Open5GS WebUI runs in its own container (WEBUI_IP), port 9999.
        'webui_address': '172.22.0.26',
        # PyHSS REST API (IMS provisioning) listens on its own container.
        'pyhss_address': '172.22.0.18',
        # The simulated gNB/UE sockets bind the host bridge IP of imsnet.
        'gnb_address': '172.22.0.1',
        'webui_port': '9999',
        'username': 'admin',
        'password': '1423',
        'plmn': '46009',
        'ki': '465B5CE8B199B49FAA5F0A2EE238A6BC',
        'opc': 'E8ED289DEBA952E4283B54E88E6183CA',
        'dnn': 'internet',
        # The Open5GS AMF config only advertises sst=1 without an SD, and
        # the subscriber template uses the same bare slice; the NG-Setup
        # S_NSSAI must match or the AMF rejects it.
        'slices': '{"SST": 1}',
        'tac': '000001',
        'pcscf_ip': '172.22.0.21',
        'pcscf_port': '5060',
    },
}

# 4G/EPC parameters (only used when an MME container is running). The
# Open5GS volte-style deployment is the reference for these.
EPC_PARAMS = {
    # 4g-volte deployment: MME S1AP listens on its container IP (MME_IP);
    # the eNB side binds the host bridge IP of the shared imsnet bridge.
    'core_address': '172.22.0.9',
    'enb_address': '172.22.0.1',
    'enb_id': '1',
    'enb_cell_id': '1000000',
    'tac': '0001',
    'apn': 'internet',
    'ims_apn': 'ims',
    'imeisv': '4370816125816151',
    'plmn': '46099',
    # Subscriber credentials as stored in the deployment's mongo
    # (open5gs db). The deployment ships its own subscribers; the UE must
    # present the same K/OPc or the MME rejects Authentication Response.
    'ki': '12341234123412341234123412340000',
    'opc': '71a121bb69baf3c0cc53fb5038a0131f',
}


def _env(name, default):
    """Read a deployment override from the environment."""
    return os.environ.get(name, default)


def params_for(core):
    """Effective deployment parameters for a 5G core type.

    Any ``CORESIM_<TYPE>_<KEY>`` environment variable (upper case, e.g.
    ``CORESIM_FREE5GC_CORE_ADDRESS``) overrides the built-in default.
    """
    merged = dict(CORE_PARAMS[core])
    prefix = f'CORESIM_{core.upper()}_'
    for key in list(merged):
        merged[key] = _env(prefix + key.upper(), merged[key])
    return merged


def epc_params():
    """Effective 4G/EPC deployment parameters (``CORESIM_EPC_<KEY>``)."""
    merged = dict(EPC_PARAMS)
    for key in list(merged):
        merged[key] = _env(f'CORESIM_EPC_{key.upper()}', merged[key])
    return merged


# ---------------------------------------------------------------------------
# Docker-based discovery
# ---------------------------------------------------------------------------

def container_map():
    """Map running container name -> image; {} when Docker is unusable."""
    docker = shutil.which('docker')
    if not docker:
        return {}
    try:
        proc = subprocess.run(
            [docker, 'ps', '--format', '{{.Names}}\t{{.Image}}'],
            capture_output=True, text=True, timeout=10, check=True)
    except (subprocess.SubprocessError, OSError):
        return {}
    mapping = {}
    for line in proc.stdout.splitlines():
        if '\t' in line:
            name, image = line.split('\t', 1)
            mapping[name.strip()] = image.strip()
    return mapping


def running_5g_cores(containers=None):
    """Which 5G core types are currently running (subset of CORE_PARAMS)."""
    containers = container_map() if containers is None else containers
    cores = []
    for name, image in containers.items():
        if name == 'amf' or name.endswith('-amf') or name.startswith('amf-'):
            if 'free5gc' in image:
                cores.append('free5gc')
            elif 'open5gs' in image or 'open5gs' in name:
                cores.append('open5gs')
    return cores


def ims_online(containers=None):
    """True when the IMS core (P-CSCF) container is up."""
    containers = container_map() if containers is None else containers
    return any(name == 'pcscf' or 'pcscf' in name for name in containers)


def epc_online(containers=None):
    """True when an EPC (MME) container is up."""
    containers = container_map() if containers is None else containers
    return any(name == 'mme' or name.endswith('-mme') for name in containers)


def restart_amf(timeout=30):
    """Restart the AMF container for a clean control-plane state.

    The Free5GC AMF keeps UE/N2 state between runs; a stale context from
    a previous test makes the next registration racy. Returns True when
    a restart happened.
    """
    docker = shutil.which('docker')
    if not docker:
        return False
    containers = container_map()
    amf = next((n for n in containers
                if n == 'amf' or n.endswith('-amf') or n.startswith('amf-')),
               None)
    if not amf:
        return False
    try:
        subprocess.run([docker, 'restart', amf], check=True,
                       capture_output=True, timeout=timeout)
    except (subprocess.SubprocessError, OSError):
        return False
    import time
    time.sleep(8)  # AMF listens on SCTP again within a few seconds
    return True
