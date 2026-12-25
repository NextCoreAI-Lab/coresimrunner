"""Shared fixtures for the functional tests.

The fixtures discover the live deployment once per session (running 5G
cores, IMS/EPC presence) and provide the per-core parameter dicts. Tests
skip automatically when the deployment they need is not running.

Set ``CORESIM_FUNC_KEEP_AMF=1`` to disable the AMF restart that the
registration/vonr tests perform for a clean control-plane state.
"""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
for _path in (os.path.dirname(REPO_ROOT), REPO_ROOT):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from tests.functional import deployment  # noqa: E402

CORE_TYPES = ['free5gc', 'open5gs']


@pytest.fixture(scope='session')
def containers():
    """Running Docker containers (name -> image), discovered once."""
    return deployment.container_map()


@pytest.fixture(scope='session')
def running_cores(containers):
    """The 5G core types that are currently up."""
    return deployment.running_5g_cores(containers)


@pytest.fixture(scope='session')
def core_params(running_cores):
    """Parameter dicts for every running 5G core, keyed by core type."""
    return {core: deployment.params_for(core) for core in running_cores}


@pytest.fixture(scope='session')
def ims_up(containers):
    """True when the IMS core is running."""
    return deployment.ims_online(containers)


@pytest.fixture(scope='session')
def epc_params():
    """Effective 4G/EPC deployment parameters."""
    return deployment.epc_params()


@pytest.fixture(scope='session')
def epc_up(containers):
    """True when an EPC (4G) is running."""
    return deployment.epc_online(containers)


@pytest.fixture(scope='session')
def imsi_start():
    """The first full IMSI of the test range (UE ...0001)."""
    plmn = '46009'
    return plmn + '0000000001'


@pytest.fixture
def clean_amf():
    """Restart the AMF before the test for a clean UE/N2 state.

    The Free5GC AMF keeps contexts between runs and a stale state makes
    registration racy; restart unless ``CORESIM_FUNC_KEEP_AMF=1``. The
    fixture always yields so the test runs even when Docker is not
    available (the CLI itself would then fail loudly enough).
    """
    if not os.environ.get('CORESIM_FUNC_KEEP_AMF'):
        deployment.restart_amf()
    yield
