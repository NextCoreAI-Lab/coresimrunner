"""Functional test: 4G attach and VoLTE IMS registration.

These tests need an EPC deployment (MME container). They are skipped on
5G-only setups; run them after bringing up the Open5GS volte-style
deployment. The SGW-U endpoint is learned from S1AP and the P-CSCF from
NAS PCO — no static user-plane configuration.
"""

import pytest

from tests.functional import cli


@pytest.fixture(scope='module')
def epc(epc_params, epc_up):
    """EPC parameters, or skip the whole module when no MME runs."""
    if not epc_up:
        pytest.skip('no EPC (MME container) running — 4G tests need the '
                    'Open5GS volte-style deployment')
    return epc_params


def test_4g_attach(epc):
    """One UE attaches (S1AP) and activates the default EPS bearer."""
    proc = cli.run_cli([
        '--mode', '4g-test', '--core-network', 'open5gs', '--count', '1',
        '--core-address', epc['core_address'],
        '--enb-address', epc['enb_address'],
        '--enb-id', epc['enb_id'], '--enb-cell-id', epc['enb_cell_id'],
        '--tac', epc['tac'], '--apn', epc['apn'],
        '--imeisv', epc['imeisv'],
        '--plmn', epc['plmn'], '--ki', epc['ki'], '--opc', epc['opc'],
    ], timeout=180)
    cli.assert_exit_ok(proc, 'Multi-UE 4G test completed successfully')


def test_4g_attach_ims(epc):
    """Attach plus the second (IMS) PDN connection and bearer."""
    proc = cli.run_cli([
        '--mode', '4g-test', '--core-network', 'open5gs', '--count', '1',
        '--core-address', epc['core_address'],
        '--enb-address', epc['enb_address'],
        '--enb-id', epc['enb_id'], '--enb-cell-id', epc['enb_cell_id'],
        '--tac', epc['tac'], '--apn', epc['apn'],
        '--ims-apn', epc['ims_apn'],
        '--imeisv', epc['imeisv'], '--enable-ims',
        '--plmn', epc['plmn'], '--ki', epc['ki'], '--opc', epc['opc'],
    ], timeout=180)
    cli.assert_exit_ok(proc, 'Multi-UE 4G test completed successfully')


def test_volte_register(epc):
    """VoLTE: attach + IMS PDN + SIP REGISTER over S1-U (no call)."""
    proc = cli.run_cli([
        '--mode', 'volte', '--skip-call', '--core-network', 'open5gs',
        '--start-imsi', epc['plmn'] + '0000000001',
        '--core-address', epc['core_address'],
        '--enb-address', epc['enb_address'],
        '--enb-id', epc['enb_id'], '--enb-cell-id', epc['enb_cell_id'],
        '--tac', epc['tac'], '--apn', epc['apn'],
        '--ims-apn', epc['ims_apn'], '--imeisv', epc['imeisv'],
        '--plmn', epc['plmn'], '--ki', epc['ki'], '--opc', epc['opc'],
        '--pcscf-port', '5060',
    ], timeout=180)
    cli.assert_exit_ok(proc, 'SIP REGISTER')
