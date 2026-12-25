#!/usr/bin/env python3
"""VoLTE (Voice over LTE) session establishment over the existing IMS stack.

The 4G user-plane endpoint is not configured statically.  The runner waits for
the separate ``ims`` PDN activation and uses the SGW-U transport address and
TEID carried by S1AP E-RAB procedures.  The P-CSCF address is learned from the
NAS Protocol Configuration Options unless a caller explicitly overrides it.
"""

import time
from typing import Optional

from loguru import logger

from coresimrunner.ims.vonr_session import VoNRSessionRunner


class VoLTESessionRunner(VoNRSessionRunner):
    """Run 4G attach, IMS PDN activation and IMS SIP signalling over S1-U."""

    session_name = "VoLTE"
    access_name = "4G"
    tunnel_endpoint_name = "SGW-U"
    tunnel_endpoint_source = "S1AP"

    def __init__(self,
                 mcc: str,
                 mnc: str,
                 imsi: Optional[str] = None,
                 ki: str = "12341234123412341234123412340000",
                 opc: str = "71a121bb69baf3c0cc53fb5038a0131f",
                 enb_address: str = "192.168.55.9",
                 mme_address: str = "192.168.55.53",
                 mme_port: int = 36412,
                 enb_id: int = 1,
                 enb_cell_id: int = 1000000,
                 pcscf_ip: Optional[str] = None,
                 pcscf_port: int = 5060,
                 ims_domain: Optional[str] = None,
                 caller_phone: str = "13012345679",
                 callee_phone: str = "13012345678",
                 smsc_number: str = "",
                 tac: str = "0001",
                 apn: str = "internet",
                 ims_apn: str = "ims",
                 imeisv: str = "4370816125816151",
                 attach_type: int = 1,
                 pdp_type: int = 1,
                 log_level: str = "INFO"):
        """Create a VoLTE runner.

        ``pcscf_ip`` is an explicit operator override only.  By default the
        P-CSCF address is taken from the IMS PDN's Protocol Configuration
        Options, and a missing address is treated as an error.
        """
        super().__init__(
            mcc=mcc,
            mnc=mnc,
            imsi=imsi,
            ki=ki,
            opc=opc,
            gnb_address=enb_address,
            amf_address=mme_address,
            pcscf_ip=pcscf_ip,
            pcscf_port=pcscf_port,
            ims_domain=ims_domain,
            caller_phone=caller_phone,
            callee_phone=callee_phone,
            smsc_number=smsc_number,
            tac=tac,
            log_level=log_level,
        )
        # The base runner stores the access nodes under its 5G names.  Keep the
        # 4G names as the public configuration and preserve the exact SCTP data.
        self.enb_address = enb_address
        self.mme_address = mme_address
        self.mme_port = mme_port
        self.enb_id = enb_id
        self.enb_cell_id = enb_cell_id
        self.apn = apn
        self.ims_apn = ims_apn
        self.imeisv = imeisv
        self.attach_type = attach_type
        self.pdp_type = pdp_type
        # 4G GTP-U carries a bare GTP-U header; QFI belongs to the 5G PDU
        # Session Container and must not be sent to an EPC SGW-U.
        self.ims_qfi = None
        self._gnb = None

    def establish_pdu_sessions(self, wait_timeout: float = 45.0) -> bool:
        """Attach on 4G, activate the IMS PDN and learn S1-U parameters."""
        from coresimrunner.integration.integrated_4g_gnb import Integrated4GGNB

        logger.info("Phase 1: 4G Registration + IMS PDN activation")
        logger.info(f"  IMSI: {self.imsi}, PLMN: {self.mcc}{self.mnc}")
        logger.info(f"  eNB: {self.enb_address}, MME: {self.mme_address}:{self.mme_port}")

        try:
            gnb = Integrated4GGNB(
                mcc=self.mcc,
                mnc=self.mnc,
                enb_name="CoreSim-VoLTE-eNB",
                enb_ip=self.enb_address,
                mme_ip=self.mme_address,
                mme_port=self.mme_port,
                enb_id=self.enb_id,
                enb_cell_id=self.enb_cell_id,
                tac=self.tac,
                plmn=self.mcc + self.mnc,
                ki=self.ki,
                opc=self.opc,
                apn=self.apn,
                enable_ims=True,
                ims_apn=self.ims_apn,
                number_of_ues=1,
                start_imsi=self.imsi,
                imeisv=self.imeisv,
                attach_type=self.attach_type,
                pdp_type=self.pdp_type,
                log_level=self.log_level,
            )
            gnb.run()

            ue = gnb.ues[0]
            start = time.time()
            while time.time() - start < wait_timeout:
                if (ue.registered
                        and ue.ims_pdn_connected
                        and ue.ims_ipv4
                        and ue.ims_sgw_ip
                        and ue.ims_sgw_teid):
                    break
                if ue.ims_pdn_error is not None:
                    break
                time.sleep(0.5)

            if ue.ims_pdn_error is not None:
                logger.error(
                    f"IMS PDN activation rejected by the network "
                    f"(ESM cause={ue.ims_pdn_error})"
                )
                gnb.close()
                return False
            if not (ue.registered and ue.ims_pdn_connected and ue.ims_ipv4):
                logger.error(
                    "4G attach or IMS PDN activation did not complete within "
                    f"{wait_timeout:g}s"
                )
                self._log_4g_progress(ue)
                gnb.close()
                return False
            if not ue.ims_sgw_ip or not ue.ims_sgw_teid:
                logger.error(
                    "IMS PDN is active but S1AP did not provide the IMS SGW-U "
                    "address and TEID; refusing to use a static fallback"
                )
                self._log_4g_progress(ue)
                gnb.close()
                return False

            self.ims_ipv4 = ue.ims_ipv4
            self.ims_teid = ue.ims_sgw_teid
            self.ims_upf_ip = ue.ims_sgw_ip
            self.ims_qfi = None
            self._learn_pcscf(ue)
            if not self.pcscf_ip:
                logger.error(
                    "IMS PDN is active but no usable IPv4 P-CSCF was learned "
                    "from the NAS PCO; refusing to continue without one"
                )
                gnb.close()
                return False

            logger.info("  IMS PDN established:")
            logger.info(f"    IMS IPv4: {self.ims_ipv4}")
            logger.info(f"    IMS TEID: 0x{int(self.ims_teid, 16):08x}")
            logger.info(f"    SGW-U IP: {self.ims_upf_ip} (learned from S1AP)")
            logger.info(f"    P-CSCF:   {self.pcscf_ip} (learned from NAS PCO)")
            logger.info(f"    Internet IPv4: {ue.pdn_address_ipv4}")

            # Keep the eNB alive: its SCTP context owns the S1-U relationship.
            self._gnb = gnb
            return True

        except Exception as exc:
            logger.error(f"Failed to establish 4G IMS bearer sessions: {exc}")
            import traceback
            traceback.print_exc()
            try:
                gnb.close()
            except Exception:
                pass
            return False

    def _learn_pcscf(self, ue):
        """Apply the PCO-learned P-CSCF unless an explicit override was given."""
        learned_ipv4 = ue.ims_pcscf_ip
        learned_ipv6 = ue.ims_pcscf_ipv6
        if self.pcscf_ip and learned_ipv4 and self.pcscf_ip != learned_ipv4:
            logger.warning(
                f"Explicit P-CSCF {self.pcscf_ip} overrides the PCO value "
                f"{learned_ipv4}"
            )
            return
        if self.pcscf_ip:
            return
        if learned_ipv4:
            self.pcscf_ip = learned_ipv4
            return
        if learned_ipv6:
            logger.error(
                f"NAS PCO provided only the IPv6 P-CSCF {learned_ipv6}; the "
                "current 4G GTP-U/SIP path requires an IPv4 P-CSCF"
            )
            return
        logger.error(
            "NAS PCO did not provide an IPv4 P-CSCF address; refusing to use "
            "a deployment-specific fallback"
        )

    @staticmethod
    def _log_4g_progress(ue):
        """Emit concrete diagnostics for a failed or incomplete 4G setup."""
        info = ue.get_session_info()
        logger.info(
            "  4G state: "
            f"registered={ue.registered}, "
            f"internet_pdn={ue.pdn_connected}, "
            f"ims_pdn={ue.ims_pdn_connected}, "
            f"ims_error={ue.ims_pdn_error}, "
            f"ims_ipv4={ue.ims_ipv4}, "
            f"ims_sgw={ue.ims_sgw_ip}, "
            f"ims_sgw_teid={ue.ims_sgw_teid}, "
            f"ims_pcscf={ue.ims_pcscf_ip}"
        )
        logger.debug(f"  4G session details: {info}")
