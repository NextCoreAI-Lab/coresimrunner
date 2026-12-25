#!/usr/bin/env python3
"""
Unit tests for the VoLTE/VoNR control-plane user-plane address learning.

Covers:
- NGAP/S1AP transport layer address decoding (decode_transport_layer_address)
- NAS PCO P-CSCF decoding (decode_protocol_configuration_options /
  decode_pcscf_addresses, TS 24.008)
- 4G IMS PDN activation state (E-RAB <-> PDN association, SGW-U learning,
  PDN Connectivity Reject handling, non-IMS default behaviour)
- 5G IMS PDU session UPF learning from NGAP (dnn2_upf_ip)
- runner guard rails: no static UPF/SGW-U/P-CSCF fallback is ever used
- CLI surface: --mode volte exists, --upf-ip / UPF_IP removed
"""

import os
import socket
import subprocess
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..'))

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))


# ---------------------------------------------------------------------------
# Transport layer address decoding (NGAP + S1AP)
# ---------------------------------------------------------------------------

class TestTransportLayerAddress(unittest.TestCase):
    """decode_transport_layer_address must accept every pycrate representation."""

    def _decode(self, raw):
        from coresimrunner.integration.integrated_messages import (
            decode_transport_layer_address,
        )
        return decode_transport_layer_address(raw)

    def test_ipv4_bitstring_tuple(self):
        # pycrate BIT STRING: (unsigned integer value, bit length)
        raw = (int.from_bytes(socket.inet_aton('192.168.100.21'), 'big'), 32)
        self.assertEqual(self._decode(raw), '192.168.100.21')

    def test_ipv6_bitstring_tuple(self):
        raw = (int.from_bytes(socket.inet_pton(socket.AF_INET6, '2001:db8::1'), 'big'), 128)
        self.assertEqual(self._decode(raw), '2001:db8::1')

    def test_ipv4_bytes(self):
        self.assertEqual(self._decode(socket.inet_aton('8.8.8.8')), '8.8.8.8')

    def test_ipv6_bytes(self):
        raw = socket.inet_pton(socket.AF_INET6, '2001:db8::1')
        self.assertEqual(self._decode(raw), '2001:db8::1')

    def test_plain_integer_ipv4(self):
        self.assertEqual(self._decode(3232235777), '192.168.1.1')

    def test_binary_bitstring(self):
        self.assertEqual(self._decode('11000000101010000000000100000001'), '192.168.1.1')

    def test_invalid_bit_length_rejected(self):
        self.assertIsNone(self._decode((1, 24)))

    def test_garbage_bytes_rejected(self):
        self.assertIsNone(self._decode(b'\x01\x02'))

    def test_none_rejected(self):
        self.assertIsNone(self._decode(None))


# ---------------------------------------------------------------------------
# NAS PCO P-CSCF decoding (TS 24.008)
# ---------------------------------------------------------------------------

def _pco(*entries):
    """Build a TS 24.008 PCO container: octet1 + (id(2B) len(1B) content)*."""
    return b'\x80' + b''.join(entries)


class TestPcoDecoding(unittest.TestCase):
    """PCO parsing must follow TS 24.008 and reject malformed containers."""

    def _decode_params(self, pco):
        from coresimrunner.integration.eNAS import (
            decode_protocol_configuration_options,
        )
        return decode_protocol_configuration_options(pco)

    def _decode_pcscf(self, pco):
        from coresimrunner.integration.eNAS import decode_pcscf_addresses
        return decode_pcscf_addresses(pco)

    def test_empty_pco(self):
        self.assertEqual(self._decode_params(b''), [])
        self.assertEqual(self._decode_params(None), [])

    def test_pcscf_ipv4(self):
        pco = _pco(b'\x00\x0c\x04' + socket.inet_aton('172.22.0.21'))
        self.assertEqual(
            self._decode_params(pco),
            [(0x000C, socket.inet_aton('172.22.0.21'))],
        )
        self.assertEqual(self._decode_pcscf(pco), {'ipv4': ['172.22.0.21'], 'ipv6': []})

    def test_pcscf_ipv6(self):
        addr = socket.inet_pton(socket.AF_INET6, '2001:db8::1')
        pco = _pco(b'\x00\x01\x10' + addr)
        self.assertEqual(
            self._decode_pcscf(pco),
            {'ipv4': [], 'ipv6': ['2001:db8::1']},
        )

    def test_multiple_pcscf_and_other_params(self):
        a = socket.inet_aton('172.22.0.21')
        b = socket.inet_aton('172.22.0.22')
        pco = _pco(
            b'\x00\x0d\x00',              # DNS IPv4 request (no content)
            b'\x00\x0c\x04' + a,
            b'\x00\x0c\x04' + b,
        )
        self.assertEqual(
            self._decode_pcscf(pco),
            {'ipv4': ['172.22.0.21', '172.22.0.22'], 'ipv6': []},
        )

    def test_truncated_param_rejected(self):
        pco = _pco(b'\x00\x0c\x04' + b'\xc0')  # length says 4, only 1 byte present
        with self.assertRaises(ValueError):
            self._decode_params(pco)
        with self.assertRaises(ValueError):
            self._decode_pcscf(pco)

    def test_bad_pcscf_length_rejected(self):
        pco = _pco(b'\x00\x0c\x03' + b'\xc0\xa1\x00')  # 3 bytes is not an IPv4
        with self.assertRaises(ValueError):
            self._decode_pcscf(pco)


# ---------------------------------------------------------------------------
# 4G IMS PDN activation state (Integrated4GUE)
# ---------------------------------------------------------------------------

def _make_4g_ue(**kwargs):
    from coresimrunner.integration.integrated_4g_ue import Integrated4GUE
    defaults = dict(
        mcc='460', mnc='99', imsi='460990000000001',
        enb_ue_s1ap_id=1, enb_address='192.168.55.9',
        mme_address='192.168.55.53', plmn='46099',
        apn='internet', logging_level='ERROR',
    )
    defaults.update(kwargs)
    return Integrated4GUE(**defaults)


class Test4GImsPdnFlow(unittest.TestCase):
    """4G attach must carry P-CSCF PCO data and request the separate IMS PDN."""

    PCO = _pco(b'\x00\x0c\x04' + socket.inet_aton('172.22.0.21'))

    def _internet_esm(self):
        from coresimrunner.integration.integrated_4g_messages import encode_apn
        return [
            ('eps bearer identity', 5),
            ('procedure transaction identity', 0),
            ('access point name', encode_apn('internet')),
            ('pdn address', b'\x01' + socket.inet_aton('10.45.0.1')),
            ('protocol configuration options', self.PCO),
        ]

    def _ims_esm(self, pti=1):
        from coresimrunner.integration.integrated_4g_messages import encode_apn
        return [
            ('eps bearer identity', 5),
            ('procedure transaction identity', pti),
            ('access point name', encode_apn('ims')),
            ('pdn address', b'\x01' + socket.inet_aton('10.46.0.1')),
            ('protocol configuration options', self.PCO),
        ]

    def test_attach_triggers_ims_pdn_request(self):
        ue = _make_4g_ue(enable_ims=True, ims_apn='ims')
        messages = ue._handle_attach_accept(
            [('esm message container', self._internet_esm())]
        )
        self.assertTrue(ue.registered)
        self.assertEqual(ue.pdn_address_ipv4, '10.45.0.1')
        # Attach Complete + IMS PDN Connectivity Request
        self.assertEqual(len(messages), 2)
        self.assertTrue(ue.ims_pdn_requested)
        self.assertEqual(ue.pending_pti_apn.get(1), 'ims')
        self.assertEqual(
            ue.pdn_sessions['internet']['pcscf_ipv4'], ['172.22.0.21'],
        )

    def test_erab_links_sgw_u_to_ims_pdn(self):
        ue = _make_4g_ue(enable_ims=True, ims_apn='ims')
        ue._handle_attach_accept([('esm message container', self._internet_esm())])
        sgw = (int.from_bytes(socket.inet_aton('192.168.100.21'), 'big'), 32)
        ue._store_erab({'e-RAB-ID': 5, 'sgw_addr': sgw, 'sgw_teid': 0x11223344})
        ue._handle_activate_default_bearer(self._ims_esm())

        self.assertTrue(ue.ims_pdn_connected)
        self.assertEqual(ue.ims_ipv4, '10.46.0.1')
        self.assertEqual(ue.ims_sgw_ip, '192.168.100.21')
        self.assertEqual(ue.ims_sgw_teid, '11223344')
        self.assertEqual(ue.ims_pcscf_ip, '172.22.0.21')

        info = ue.get_session_info()
        self.assertTrue(info['ims_pdn_connected'])
        self.assertEqual(info['ims_sgw_ip'], '192.168.100.21')
        self.assertEqual(info['ims_pcscf_ip'], '172.22.0.21')
        self.assertEqual(info['pdn_sessions']['ims']['eps_bearer_id'], 5)

    def test_pdn_reject_records_error(self):
        ue = _make_4g_ue(enable_ims=True, ims_apn='ims')
        ue.ims_pdn_requested = True
        ue.pending_pti_apn[1] = 'ims'
        ue._handle_pdn_connectivity_reject(
            [('procedure transaction identity', 1), ('esm cause', 27)]
        )
        self.assertEqual(ue.ims_pdn_error, 27)
        self.assertFalse(ue.ims_pdn_connected)

    def test_no_ims_request_when_disabled(self):
        ue = _make_4g_ue()  # enable_ims defaults to False
        messages = ue._handle_attach_accept(
            [('esm message container', self._internet_esm())]
        )
        self.assertEqual(len(messages), 1)  # Attach Complete only
        self.assertFalse(ue.ims_pdn_requested)


# ---------------------------------------------------------------------------
# 5G IMS PDU session UPF learning (IntegratedUE)
# ---------------------------------------------------------------------------

class Test5GImsUpfLearning(unittest.TestCase):
    """The IMS UPF N3 address must be stored from the NGAP setup transfer."""

    def _make_ue(self):
        from coresimrunner.integration.integrated_ue import IntegratedUE
        ue = IntegratedUE(
            mcc='460', mnc='09', imsi='460090000000001',
            ran_ue_ngap_id=1, gnb_nr_cell_id=1,
            gnb_address='192.168.55.9',
            dnn='internet', enable_ims=True,
            logging_level='ERROR',
        )
        # NAS security context as it exists after SMC in the real flow
        ue.ciphAlgo = 0
        ue.ntegAlgo = 2
        ue.k_nas_enc = b'\x00' * 16
        ue.k_nas_int = b'\x11' * 16
        ue.amf_ue_ngap_id = 42
        return ue

    def test_ims_upf_saved_from_ngap(self):
        ue = self._make_ue()
        ue._configure_dnn_session(
            '10.46.0.5', bytes.fromhex('00a1b2c3'), 7, {'SST': 1}, 'ims', 2,
            '172.22.0.9',
        )
        self.assertTrue(ue.dnn2_ims_connected)
        self.assertEqual(ue.dnn2_upf_ip, '172.22.0.9')
        self.assertEqual(ue.dnn2_gtp_teid, '00a1b2c3')
        self.assertEqual(ue.session_info['ims']['upf_ip'], '172.22.0.9')

    def test_sessions_keep_distinct_upfs(self):
        ue = self._make_ue()
        ue._configure_dnn_session(
            '10.46.0.5', bytes.fromhex('00a1b2c3'), 7, {'SST': 1}, 'ims', 2,
            '172.22.0.9',
        )
        ue._configure_dnn_session(
            '10.45.0.5', bytes.fromhex('00112233'), 5, {'SST': 1}, 'internet', 1,
            '172.22.0.8',
        )
        self.assertEqual(ue.upf_ip, '172.22.0.8')
        self.assertEqual(ue.dnn2_upf_ip, '172.22.0.9')


# ---------------------------------------------------------------------------
# Runner guard rails (mocked access nodes)
# ---------------------------------------------------------------------------

class Fake5GUe:
    def __init__(self, upf_ip=None, teid='00a1b2c3', connected=True):
        self.dnn_ipv4 = '10.45.0.1'
        self.dnn2_ims_connected = connected
        self.dnn2_ipv4 = '10.46.0.1' if connected else None
        self.dnn2_upf_ip = upf_ip
        self.dnn2_gtp_teid = teid if connected else None
        self.dnn2_ims_qos = 7


class Fake5GGnb:
    def __init__(self, ue=None, **kwargs):
        self.ues = [ue or Fake5GUe()]
        self.closed = False

    def run(self):
        pass

    def close(self):
        self.closed = True


class Fake4GUe:
    def __init__(self, registered=True, ims_connected=True, ims_ipv4='10.46.0.1',
                 sgw_ip='192.168.100.21', sgw_teid='11223344',
                 pcscf_ipv4='172.22.0.21', pcscf_ipv6=None, ims_error=None,
                 internet_ipv4='10.45.0.1'):
        self.registered = registered
        self.pdn_connected = True
        self.pdn_address_ipv4 = internet_ipv4
        self.ims_pdn_connected = ims_connected
        self.ims_pdn_error = ims_error
        self.ims_ipv4 = ims_ipv4
        self.ims_ipv6 = None
        self.ims_sgw_ip = sgw_ip
        self.ims_sgw_teid = sgw_teid
        self.ims_pcscf_ip = pcscf_ipv4
        self.ims_pcscf_ipv6 = pcscf_ipv6
        # _log_4g_progress() reads get_session_info()
        self.session_info = {}

    def get_session_info(self):
        return self.session_info


class Fake4GGnb:
    def __init__(self, ue=None, **kwargs):
        self.ues = [ue or Fake4GUe()]
        self.closed = False

    def run(self):
        pass

    def close(self):
        self.closed = True


class TestVoNRRunnerGuardRails(unittest.TestCase):
    """VoNR must fail closed when NGAP does not deliver the IMS UPF endpoint."""

    def _runner(self):
        from coresimrunner.ims.vonr_session import VoNRSessionRunner
        return VoNRSessionRunner(
            mcc='460', mnc='09', imsi='460090000000001',
            gnb_address='192.168.55.9', amf_address='192.168.55.53',
            pcscf_ip='172.22.0.21', log_level='ERROR',
        )

    def test_class_labels(self):
        runner = self._runner()
        self.assertEqual(runner.session_name, 'VoNR')
        self.assertEqual(runner.tunnel_endpoint_name, 'UPF')
        self.assertEqual(runner.tunnel_endpoint_source, 'NGAP')

    def test_missing_ngap_upf_fails_closed(self):
        fake = Fake5GGnb(ue=Fake5GUe(upf_ip=None))
        with mock.patch(
            'coresimrunner.integration.integrated_gnb.IntegratedGNB',
            lambda **kw: fake,
        ):
            runner = self._runner()
            self.assertFalse(runner.establish_pdu_sessions(wait_timeout=0.1))
            self.assertIsNone(runner.ims_upf_ip)
            self.assertTrue(fake.closed)  # access context must be torn down

    def test_missing_ngap_teid_fails_closed(self):
        with mock.patch(
            'coresimrunner.integration.integrated_gnb.IntegratedGNB',
            lambda **kw: Fake5GGnb(ue=Fake5GUe(upf_ip='172.22.0.9', teid=None)),
        ):
            runner = self._runner()
            self.assertFalse(runner.establish_pdu_sessions(wait_timeout=0.1))

    def test_ngap_data_is_used_when_present(self):
        fake = Fake5GGnb(ue=Fake5GUe(upf_ip='172.22.0.9'))
        with mock.patch(
            'coresimrunner.integration.integrated_gnb.IntegratedGNB',
            lambda **kw: fake,
        ):
            runner = self._runner()
            self.assertTrue(runner.establish_pdu_sessions(wait_timeout=0.1))
            self.assertEqual(runner.ims_upf_ip, '172.22.0.9')
            self.assertEqual(runner.ims_teid, '00a1b2c3')
            self.assertEqual(runner.ims_qfi, 7)
        runner.close()
        self.assertTrue(fake.closed)


class TestVoLTRunnerGuardRails(unittest.TestCase):
    """VoLTE must fail closed without S1AP SGW-U data or a PCO P-CSCF."""

    def _runner(self, **kwargs):
        from coresimrunner.ims.volte_session import VoLTESessionRunner
        defaults = dict(
            mcc='460', mnc='99', imsi='460990000000001',
            enb_address='192.168.55.9', mme_address='192.168.55.53',
            log_level='ERROR',
        )
        defaults.update(kwargs)
        return VoLTESessionRunner(**defaults)

    def _establish(self, runner, ue):
        fake = Fake4GGnb(ue=ue)
        with mock.patch(
            'coresimrunner.integration.integrated_4g_gnb.Integrated4GGNB',
            lambda **kw: fake,
        ):
            result = runner.establish_pdu_sessions(wait_timeout=0.1)
        return result, fake

    def test_class_labels(self):
        runner = self._runner()
        self.assertEqual(runner.session_name, 'VoLTE')
        self.assertEqual(runner.access_name, '4G')
        self.assertEqual(runner.tunnel_endpoint_name, 'SGW-U')
        self.assertEqual(runner.tunnel_endpoint_source, 'S1AP')

    def test_missing_sgw_u_fails_closed(self):
        ue = Fake4GUe(sgw_ip=None, sgw_teid=None)
        result, fake = self._establish(self._runner(), ue)
        self.assertFalse(result)
        self.assertTrue(fake.closed)
        self.assertIsNone(self._runner().ims_upf_ip)

    def test_ims_pdn_reject_fails_fast(self):
        ue = Fake4GUe(ims_connected=False, ims_ipv4=None, ims_error=27)
        result, fake = self._establish(self._runner(), ue)
        self.assertFalse(result)
        self.assertTrue(fake.closed)

    def test_success_learns_sgw_u_and_pcscf(self):
        ue = Fake4GUe()
        runner = self._runner()
        result, fake = self._establish(runner, ue)
        self.assertTrue(result)
        self.assertFalse(fake.closed)  # eNB must stay alive for S1-U
        self.assertEqual(runner.ims_upf_ip, '192.168.100.21')
        self.assertEqual(runner.ims_teid, '11223344')
        self.assertEqual(runner.ims_qfi, None)  # bare 4G GTP-U
        self.assertEqual(runner.pcscf_ip, '172.22.0.21')
        runner.close()
        self.assertTrue(fake.closed)

    def test_explicit_pcscf_override_is_kept(self):
        ue = Fake4GUe(pcscf_ipv4='172.22.0.21')
        runner = self._runner(pcscf_ip='10.9.9.9')
        result, _fake = self._establish(runner, ue)
        self.assertTrue(result)
        self.assertEqual(runner.pcscf_ip, '10.9.9.9')
        runner.close()

    def test_no_pco_pcscf_fails_closed(self):
        ue = Fake4GUe(pcscf_ipv4=None)
        result, fake = self._establish(self._runner(), ue)
        self.assertFalse(result)
        self.assertTrue(fake.closed)

    def test_ipv6_only_pcscf_fails_closed(self):
        ue = Fake4GUe(pcscf_ipv4=None, pcscf_ipv6='2001:db8::1')
        result, fake = self._establish(self._runner(), ue)
        self.assertFalse(result)
        self.assertTrue(fake.closed)


# ---------------------------------------------------------------------------
# CLI surface
# ---------------------------------------------------------------------------

class TestCliSurface(unittest.TestCase):
    """The CLI must expose --mode volte and must not expose a static UPF."""

    @classmethod
    def _help_text(cls):
        env = dict(os.environ)
        env['PYTHONPATH'] = os.path.dirname(_PROJECT_ROOT)
        result = subprocess.run(
            [sys.executable, os.path.join(_PROJECT_ROOT, 'coresim_runner.py'), '--help'],
            capture_output=True, text=True, cwd=_PROJECT_ROOT, timeout=120,
            env=env,
        )
        return result.stdout

    def test_volte_mode_available(self):
        self.assertIn('--mode', self._help_text())

    def test_no_static_upf_option(self):
        self.assertNotIn('--upf-ip', self._help_text())

    def test_ims_apn_option_available(self):
        self.assertIn('--ims-apn', self._help_text())

    def test_env_mapping_has_no_upf_ip(self):
        from coresimrunner.coresim_runner import _CLI_ENV_MAPPING
        self.assertNotIn('upf_ip', _CLI_ENV_MAPPING)
        self.assertIn('ims_apn', _CLI_ENV_MAPPING)

    def test_run_volte_exists(self):
        import coresimrunner.coresim_runner as runner_mod
        self.assertTrue(callable(getattr(runner_mod, 'run_volte', None)))


if __name__ == '__main__':
    unittest.main(verbosity=2)
