"""Functional test: sequential 2-round registration with GTP-U.

Round 1 registers both UEs and captures their IPs + TEIDs from NGAP;
round 2 re-registers with GTP-U encapsulated NAS messages sent straight
at the UPF (default port 2152). seq-reg needs two subscribers, so the
test provisions them first and removes the second one afterwards (the
first subscriber is shared with the registration/vonr tests).
"""

import pytest

from tests.functional import cli

CORE_TYPES = ['free5gc', 'open5gs']


@pytest.mark.parametrize('core', CORE_TYPES)
def test_seqreg(core, running_cores, core_params, imsi_start, clean_amf):
    """Two UEs complete both registration rounds."""
    if core not in running_cores:
        pytest.skip(f"{core} 5G core is not running (found: {running_cores})")
    p = core_params[core]
    imsi_second = imsi_start[:-1] + '2'

    # Both seq-reg UEs need a subscription; (re)provision them.
    provision = cli.run_cli([
        '--mode', 'provision', '--core-network', core, '--count', '2',
        '--core-address', p['webui_address'],
        '--webui-port', p['webui_port'],
        '--username', p['username'], '--password', p['password'],
        '--plmn', p['plmn'], '--initial-imsi-index', '1',
        '--ki', p['ki'], '--opc', p['opc'],
        *(['--pyhss-address', p['pyhss_address']] if p.get('pyhss_address') else []),
    ], timeout=120)
    cli.assert_exit_ok(provision)

    proc = cli.run_cli([
        '--mode', 'seq-reg', '--core-network', core,
        '--imsi', imsi_start, imsi_second,
        '--core-address', p['core_address'],
        '--gnb-address', p['gnb_address'],
        '--plmn', p['plmn'], '--ki', p['ki'], '--opc', p['opc'],
        '--slices', p['slices'],
        '--gtpu-port', '2152',
    ], timeout=240)
    cli.assert_exit_ok(proc,
                       'Sequential registration with GTP-U encapsulation '
                       'completed',
                       # A skipped round 2 still exits 0; the suite must
                       # not accept a run where the tunnel was never used.
                       must_not_contain=('Round 2 SKIPPED',))

    # Remove the second subscriber again; the first one stays for the
    # registration/vonr tests.
    cleanup = cli.run_cli([
        '--mode', 'provision', '--core-network', core, '--count', '1',
        '--delete', '--initial-imsi-index', '2',
        '--core-address', p['webui_address'],
        '--webui-port', p['webui_port'],
        '--username', p['username'], '--password', p['password'],
        '--plmn', p['plmn'],
        *(['--pyhss-address', p['pyhss_address']] if p.get('pyhss_address') else []),
    ], timeout=90)
    # free5gc prints "Deleteed N/N subscriptions successfully" (sic) while
    # open5gs prints "All subscriptions deleted successfully"; match either.
    cli.assert_exit_ok(cleanup, 'successfully')
