"""Functional test: subscription provisioning (WebUI / Webconsole).

For every running 5G core the test provisions one subscription and then
deletes it again through the real CLI, exercising the whole management
path (login, REST API, template fill-in).
"""

import pytest

from tests.functional import cli

CORE_TYPES = ['free5gc', 'open5gs']


def _require_core(core, running_cores):
    if core not in running_cores:
        pytest.skip(f"{core} 5G core is not running (found: {running_cores})")


@pytest.mark.parametrize('core', CORE_TYPES)
def test_provision_and_delete(core, running_cores, core_params):
    """Provision one subscription, then delete it again — exit 0 both ways.

    A dedicated IMSI (index 9) is used so the shared test subscriber
    (...0001) that the registration/vonr tests depend on is untouched.
    """
    _require_core(core, running_cores)
    p = core_params[core]

    provision = cli.run_cli([
        '--mode', 'provision', '--core-network', core, '--count', '1',
        '--core-address', p['webui_address'],
        '--webui-port', p['webui_port'],
        '--username', p['username'], '--password', p['password'],
        '--plmn', p['plmn'], '--initial-imsi-index', '9',
        '--ki', p['ki'], '--opc', p['opc'],
        *(['--pyhss-address', p['pyhss_address']] if p.get('pyhss_address') else []),
    ], timeout=90)
    cli.assert_exit_ok(provision, 'successfully')

    delete = cli.run_cli([
        '--mode', 'provision', '--core-network', core, '--count', '1',
        '--delete',
        '--core-address', p['webui_address'],
        '--webui-port', p['webui_port'],
        '--username', p['username'], '--password', p['password'],
        '--plmn', p['plmn'], '--initial-imsi-index', '9',
        *(['--pyhss-address', p['pyhss_address']] if p.get('pyhss_address') else []),
    ], timeout=90)
    cli.assert_exit_ok(delete, 'successfully')
