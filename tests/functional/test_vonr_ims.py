"""Functional test: VoNR IMS registration and SMS over IMS.

Phase 1 (5G registration + IMS PDU session) and phase 2 (SIP REGISTER
with IMS AKA) run against the live core + P-CSCF. Every outbound SIP
message is printed by the CLI as ``SIP TX -->``, which the tests use to
verify the dialled signalling is visible in the log.
"""

import pytest

from tests.functional import cli

CORE_TYPES = ['free5gc', 'open5gs']


def _require(core, running_cores, ims_up):
    if core not in running_cores:
        pytest.skip(f"{core} 5G core is not running (found: {running_cores})")
    if not ims_up:
        pytest.skip('IMS core (P-CSCF) is not running')


@pytest.mark.parametrize('core', CORE_TYPES)
def test_vonr_register(core, running_cores, core_params, imsi_start,
                       ims_up, clean_amf):
    """REGISTER -> 401 -> AKAv1-MD5 -> 200 OK over the GTP-U tunnel."""
    _require(core, running_cores, ims_up)
    p = core_params[core]

    proc = cli.run_cli([
        '--mode', 'vonr', '--skip-call', '--core-network', core,
        '--imsi', imsi_start,
        '--core-address', p['core_address'],
        '--gnb-address', p['gnb_address'],
        '--plmn', p['plmn'], '--ki', p['ki'], '--opc', p['opc'],
        '--slices', p['slices'],
        '--pcscf-ip', p['pcscf_ip'], '--pcscf-port', p['pcscf_port'],
    ], timeout=180)
    cli.assert_exit_ok(proc,
                       'SIP REGISTER successful',
                       'VoNR IMS session establishment completed',
                       'SIP TX -->')


@pytest.mark.parametrize('core', CORE_TYPES)
def test_vonr_sms(core, running_cores, core_params, imsi_start,
                  ims_up, clean_amf):
    """Same registration flow, then an MO SMS via SIP MESSAGE."""
    _require(core, running_cores, ims_up)
    p = core_params[core]

    proc = cli.run_cli([
        '--mode', 'vonr', '--skip-call', '--core-network', core,
        '--imsi', imsi_start,
        '--core-address', p['core_address'],
        '--gnb-address', p['gnb_address'],
        '--plmn', p['plmn'], '--ki', p['ki'], '--opc', p['opc'],
        '--slices', p['slices'],
        '--pcscf-ip', p['pcscf_ip'], '--pcscf-port', p['pcscf_port'],
        '--smsc', '13012345600', '--sms-text', 'functional test SMS',
    ], timeout=180)
    cli.assert_exit_ok(proc,
                       'VoNR IMS session establishment completed',
                       'SMS over IMS:     OK')
