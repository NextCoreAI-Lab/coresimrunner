"""Functional test: 5G registration + PDU session establishment.

Runs the full NAS registration (NGAP/SCTP) of one UE against the live
AMF, establishes the internet PDU session and — with ``--enable-ims`` —
the IMS PDU session, then checks the runner's final status summary.
"""

import pytest

from tests.functional import cli

CORE_TYPES = ['free5gc', 'open5gs']


def _require_core(core, running_cores):
    if core not in running_cores:
        pytest.skip(f"{core} 5G core is not running (found: {running_cores})")


@pytest.mark.parametrize('core', CORE_TYPES)
def test_ue_test_5g(core, running_cores, core_params, imsi_start, clean_amf):
    """One UE registers and establishes both PDU sessions."""
    _require_core(core, running_cores)
    p = core_params[core]

    proc = cli.run_cli([
        '--mode', 'ue-test', '--core-network', core, '--count', '1',
        '--start-imsi', imsi_start,
        '--core-address', p['core_address'],
        '--gnb-address', p['gnb_address'],
        '--plmn', p['plmn'], '--ki', p['ki'], '--opc', p['opc'],
        '--slices', p['slices'],
        '--dnn', p['dnn'], '--tac', p['tac'],
        '--enable-ims',
    ], timeout=180)
    cli.assert_exit_ok(proc,
                       'Multi-UE 5G test completed successfully',
                       'Failed: 0',
                       '1/1 registered')
