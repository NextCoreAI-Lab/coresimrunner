#!/usr/bin/env python3
"""
CoreSimRunner - 5G/4G Core Network Subscription Provisioning and Multi-UE Testing

This script provides functionality to:
1. Provision or delete subscriptions in different 5G core networks (Free5GC, Open5GS)
2. Perform multi-UE concurrent registration and PDU session establishment testing for 5G
3. Perform multi-UE concurrent registration and PDN session establishment testing for 4G
"""

import argparse
import sys
import os
import time

# Ensure the parent directory is on sys.path so that
# `from coresimrunner.xxx import ...` works when running
# this script directly from inside the package directory.
_PKG_PARENT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PKG_PARENT not in sys.path:
    sys.path.insert(0, _PKG_PARENT)

from loguru import logger

from coresimrunner.runner.config_loader import ConfigLoader
from coresimrunner.core_network.core_network_factory import create_core_network
from coresimrunner.runner.ue_test_runner import UETestRunner
from coresimrunner.integration.integrated_4g_gnb import Integrated4GGNB
from coresimrunner.integration.integrated_4g_ue import _format_sgw_addr, _format_teid
from coresimrunner.integration.integrated_messages import (
    build_imsi, imsi_from_index, msin_of, validate_imsi,
)
from coresimrunner.runner.sequential_reg_runner import SequentialRegRunner
from coresimrunner.ims.vonr_session import VoNRSessionRunner
from coresimrunner.ims.volte_session import VoLTESessionRunner


def provision_subscriptions(count: int, core_network_type: str, delete: bool = False, delete_all: bool = False, config_loader: ConfigLoader = None):
    """
    Provision or delete subscriptions in the specified core network.
    
    Args:
        count: Number of subscriptions to provision/delete
        core_network_type: Type of core network ('free5gc', 'open5gs', 'custom')
        delete: If True, delete subscriptions instead of provisioning
        delete_all: If True, delete ALL subscriptions (ignores count)
        config_loader: Pre-configured ConfigLoader (carries --env-file and CLI overrides)
    """
    try:
        if config_loader is None:
            config_loader = ConfigLoader()
        core_network = create_core_network(core_network_type, config_loader)
        if core_network is None:
            logger.error(f"Unsupported core network type '{core_network_type}'")
            return False
        
        if delete_all:
            logger.info(f"Deleting ALL subscriptions on {core_network_type}...")
            success = core_network.delete_all_subscriptions()
            if success:
                logger.info("All subscriptions deleted successfully")
            return success
        
        action = "Delete" if delete else "Provision"
        logger.info(f"{action}ing {count} subscriptions on {core_network_type}...")
        
        if delete:
            success = core_network.delete_subscriptions(count)
        else:
            success = core_network.provision_subscriptions(count)
        
        if success:
            logger.info(f"{action}ed {count}/{count} subscriptions successfully")
        return success
            
    except Exception as e:
        logger.error(f"Error during subscription {'deletion' if delete else 'provisioning'}: {e}")
        import traceback
        traceback.print_exc()
        return False


def _parse_slices(config_loader):
    """Parse the SLICES JSON value (CLI --slices override or .env).

    SD is a hex string in the config (e.g. "010203") and is normalized
    to its integer value; malformed entries fall back to an SST-only
    slice so a bad config line cannot abort the run with a traceback.
    """
    import json
    slices_config = config_loader.get("SLICES", '{"SST": 1}')
    try:
        slices = json.loads(slices_config.replace("'", '"'))
    except Exception:
        logger.warning(
            f"Invalid SLICES value {slices_config!r}; using SST-only slice")
        slices = {"SST": 1}
    if "SD" in slices and isinstance(slices["SD"], str):
        try:
            slices["SD"] = int(slices["SD"], 16)
        except ValueError:
            logger.warning(
                f"Invalid SD {slices['SD']!r}; dropping SD from slice")
            slices["SD"] = None
    return slices


def _resolve_start_imsi(args, config_loader, plmn):
    """Resolve the starting full IMSI (15 digits) used for UE testing.

    Configuration precedence (highest first):
      1. CLI  --start-imsi <full IMSI>
      2. .env START_IMSI=<full IMSI>
      3. .env INITIAL_IMSI_INDEX, expanded to a full IMSI using the PLMN

    Whichever source wins, the value is validated as a full 15-digit IMSI whose
    prefix matches ``plmn``. This keeps the .env and command-line configuration
    paths symmetric: both accept a complete IMSI, and the command line wins.
    """
    raw = getattr(args, "start_imsi", None) or config_loader.get("START_IMSI")
    if raw:
        return validate_imsi(raw, plmn)
    return imsi_from_index(plmn, config_loader.get_int("INITIAL_IMSI_INDEX", 1))


def run_5g_test(args, config_loader):
    """
    Run 5G UE registration and PDU session establishment test.
    """
    try:
        # Get configuration values from .env or use provided arguments
        network_config = config_loader.get_network_config(args.core_network)
        
        plmn = args.plmn or config_loader.get_plmn()
        mcc = plmn[:3]
        mnc = plmn[3:]
        ki = args.ki or config_loader.get("PERMANENT_KEY", "12341234123412341234123412340000")
        opc = args.opc or config_loader.get("OPC_VALUE", "71a121bb69baf3c0cc53fb5038a0131f")
        start_imsi = _resolve_start_imsi(args, config_loader, plmn)
        gnb_address = args.gnb_address or config_loader.get("GNB_ADDRESS", "192.168.55.9")
        amf_address = args.core_address or config_loader.get_core_address()
        dnn = args.dnn or config_loader.get("DNN", "internet")
        tac = args.tac or config_loader.get("TAC", "000001")
        gnb_nr_cell_id = config_loader.get_int("GNB_NR_CELL_ID", 1)
        log_level = args.log_level or config_loader.get("LOG_LEVEL", "INFO")
        count = args.count if args.count is not None else config_loader.get_int("DEFAULT_SUBSCRIPTION_COUNT", 2)
        action = args.action if hasattr(args, 'action') and args.action != 'register' else None

        # Slice config: CLI --slices overrides the .env SLICES value
        slices = _parse_slices(config_loader)

        runner = UETestRunner(
            mcc=mcc,
            mnc=mnc,
            gnb_address=gnb_address,
            amf_address=amf_address,
            number_of_ues=count,
            start_imsi=start_imsi,
            ki=ki,
            opc=opc,
            dnn=dnn,
            tac=tac,
            gnb_nr_cell_id=gnb_nr_cell_id,
            slices=slices,
            log_level=log_level
        )
        
        print(f"\n{'='*60}")
        print(f"Starting Multi-UE Concurrent Registration Test (5G)")
        print(f"{'='*60}")
        print(f"Core Network: {args.core_network}")
        print(f"Number of UEs: {count}")
        print(f"gNodeB Address: {gnb_address}")
        print(f"AMF Address: {amf_address}")
        print(f"PLMN: {plmn}")
        print(f"Starting IMSI: {start_imsi}")
        print(f"DNN: {dnn}")
        print(f"TAC: {tac}")
        if action:
            print(f"Post-registration action: {action}")
        print(f"{'='*60}\n")
        
        success = runner.run_test(action=action)
        return success
        
    except Exception as e:
        print(f"Error running 5G test: {e}")
        import traceback
        traceback.print_exc()
        return False


def run_seq_reg(args, config_loader):
    """
    Run sequential 2-round registration with GTP-U encapsulation.

    Round 1: Register each UE one-by-one, capture IP + TEID.
    Round 2: Deregister, send GTP-U encapsulated NAS, re-register.
    """
    try:
        network_config = config_loader.get_network_config(args.core_network)

        plmn = args.plmn or config_loader.get_plmn()
        mcc = plmn[:3]
        mnc = plmn[3:]
        ki = args.ki or config_loader.get("PERMANENT_KEY", "12341234123412341234123412340000")
        opc = args.opc or config_loader.get("OPC_VALUE", "71a121bb69baf3c0cc53fb5038a0131f")
        gnb_address = args.gnb_address or config_loader.get("GNB_ADDRESS", "192.168.55.9")
        amf_address = args.core_address or config_loader.get_core_address()
        dnn = args.dnn or config_loader.get("DNN", "internet")
        tac = args.tac or config_loader.get("TAC", "000001")
        gnb_nr_cell_id = config_loader.get_int("GNB_NR_CELL_ID", 1)
        log_level = args.log_level or config_loader.get("LOG_LEVEL", "INFO")

        # Build IMSI list: from --imsi args (full IMSIs) or from a start IMSI + count
        if hasattr(args, 'imsi') and args.imsi:
            imsi_list = [validate_imsi(x, plmn) for x in args.imsi]
        else:
            start_imsi = _resolve_start_imsi(args, config_loader, plmn)
            start_msin = int(msin_of(start_imsi, plmn))
            count = args.count if args.count is not None else config_loader.get_int("DEFAULT_SUBSCRIPTION_COUNT", 2)
            imsi_list = [build_imsi(plmn, str(start_msin + i)) for i in range(count)]

        # Slice config
        slices = _parse_slices(config_loader)

        gtpu_port = args.gtpu_port if hasattr(args, 'gtpu_port') and args.gtpu_port else config_loader.get_int("GTPU_PORT", 2152)

        print(f"\n{'='*60}")
        print(f"Sequential Registration with GTP-U Encapsulation")
        print(f"{'='*60}")
        print(f"Core Network:  {args.core_network}")
        print(f"UE Count:      {len(imsi_list)}")
        print(f"IMSI List:     {imsi_list}")
        print(f"gNodeB Addr:   {gnb_address}")
        print(f"AMF Addr:      {amf_address}")
        print(f"GTP-U Port:   {gtpu_port}")
        print(f"PLMN:          {plmn}")
        print(f"DNN:           {dnn}")
        print(f"TAC:           {tac}")
        print(f"{'='*60}\n")

        runner = SequentialRegRunner(
            mcc=mcc,
            mnc=mnc,
            gnb_address=gnb_address,
            amf_address=amf_address,
            imsi_list=imsi_list,
            ki=ki,
            opc=opc,
            dnn=dnn,
            tac=tac,
            gnb_nr_cell_id=gnb_nr_cell_id,
            slices=slices,
            log_level=log_level,
            gtpu_target_port=gtpu_port,
        )

        success = runner.run()
        return success

    except Exception as e:
        print(f"Error running sequential registration: {e}")
        import traceback
        traceback.print_exc()
        return False


def run_vonr(args, config_loader):
    """
    Run VoNR IMS session establishment: 5G registration + IMS PDU + SIP REGISTER + VoNR call.

    Sends SIP messages through the UPF GTP-U tunnel to the P-CSCF,
    performing IMS registration and optionally a VoNR INVITE call.
    """
    try:
        plmn = args.plmn or config_loader.get_plmn()
        mcc = plmn[:3]
        mnc = plmn[3:]
        ki = args.ki or config_loader.get("PERMANENT_KEY", "12341234123412341234123412340000")
        opc = args.opc or config_loader.get("OPC_VALUE", "71a121bb69baf3c0cc53fb5038a0131f")
        gnb_address = args.gnb_address or config_loader.get("GNB_ADDRESS", "192.168.55.9")
        amf_address = args.core_address or config_loader.get_core_address()
        tac = args.tac or config_loader.get("TAC", "000001")
        log_level = args.log_level or config_loader.get("LOG_LEVEL", "INFO")

        # IMSI (single UE). --imsi uses nargs='+' so it arrives as a list; take the
        # first entry. Otherwise fall back to --start-imsi / .env START_IMSI /
        # INITIAL_IMSI_INDEX via the shared resolver. All are full 15-digit IMSIs.
        if hasattr(args, 'imsi') and args.imsi:
            imsi = validate_imsi(args.imsi[0], plmn)
        else:
            imsi = _resolve_start_imsi(args, config_loader, plmn)

        # Slice config
        slices = _parse_slices(config_loader)

        # VoNR parameters. The UPF address is never configured here: it is
        # taken from the IMS PDU session's NGAP Setup Request transfer IE.
        pcscf_ip = args.pcscf_ip or config_loader.get("PCSCF_IP", "172.22.0.21")
        pcscf_port = args.pcscf_port or config_loader.get_int("PCSCF_PORT", 5060)
        ims_domain = args.ims_domain or None  # auto-derive from PLMN
        caller_phone = args.caller_phone or config_loader.get("CALLER_PHONE", "13012345679")
        callee_phone = args.callee_phone or config_loader.get("CALLEE_PHONE", "13012345678")
        skip_call = args.skip_call

        # SMS over IMS (TS 24.341) parameters — sent only if sms_text is set
        smsc_number = args.smsc or config_loader.get("SMSC_ADDR", "")
        sms_text = args.sms_text or config_loader.get("SMS_TEXT")
        sms_dest = args.sms_dest or config_loader.get("SMS_DEST")

        print(f"\n{'='*70}")
        print(f"  VoNR IMS Session Establishment")
        print(f"{'='*70}")
        print(f"  PLMN:       {plmn} (MCC={mcc}, MNC={mnc})")
        print(f"  IMSI:       {imsi}")
        print(f"  gNB:        {gnb_address}")
        print(f"  AMF:        {amf_address}")
        print(f"  UPF:        learned from NGAP")
        print(f"  P-CSCF:     {pcscf_ip}:{pcscf_port}")
        print(f"  Caller:     {caller_phone}")
        print(f"  Callee:     {callee_phone}")
        print(f"  Skip Call:  {skip_call}")
        if sms_text is not None:
            print(f"  SMSC:       {smsc_number or '(unset)'}")
            print(f"  SMS Text:   {sms_text!r}")
            print(f"  SMS Dest:   {sms_dest or callee_phone}")
        print(f"{'='*70}\n")

        runner = VoNRSessionRunner(
            mcc=mcc,
            mnc=mnc,
            imsi=imsi,
            ki=ki,
            opc=opc,
            gnb_address=gnb_address,
            amf_address=amf_address,
            pcscf_ip=pcscf_ip,
            pcscf_port=pcscf_port,
            ims_domain=ims_domain,
            caller_phone=caller_phone,
            callee_phone=callee_phone,
            smsc_number=smsc_number,
            tac=tac,
            slices=slices,
            log_level=log_level,
        )

        return runner.run(skip_call=skip_call,
                          sms_text=sms_text,
                          sms_dest=sms_dest)

    except Exception as e:
        print(f"Error running VoNR session: {e}")
        import traceback
        traceback.print_exc()
        return False


def run_volte(args, config_loader):
    """Run VoLTE: 4G attach + IMS PDN + SIP REGISTER and optional call/SMS."""
    try:
        plmn = args.plmn or config_loader.get_plmn()
        mcc = plmn[:3]
        mnc = plmn[3:]
        ki = args.ki or config_loader.get("PERMANENT_KEY", "12341234123412341234123412340000")
        opc = args.opc or config_loader.get("OPC_VALUE", "71a121bb69baf3c0cc53fb5038a0131f")
        enb_address = args.enb_address or config_loader.get("ENB_ADDRESS", "192.168.55.9")
        mme_address = args.core_address or config_loader.get_core_address()
        mme_port = args.mme_port if args.mme_port is not None else config_loader.get_int("MME_PORT", 36412)
        # Accept "ip:port" in --core-address as a convenience; the explicit
        # --mme-port still wins when provided.
        if mme_address and ":" in mme_address:
            host, _, port_str = mme_address.rpartition(":")
            if host and port_str.isdigit():
                mme_address = host
                if args.mme_port is None:
                    mme_port = int(port_str)
        enb_id = args.enb_id if args.enb_id is not None else config_loader.get_int("ENB_ID", 1)
        enb_cell_id = args.enb_cell_id if args.enb_cell_id is not None else config_loader.get_int("ENB_CELL_ID", 1000000)
        tac = args.tac or config_loader.get("TAC", "0001")
        apn = args.apn or config_loader.get("APN", "internet")
        ims_apn = args.ims_apn or config_loader.get("IMS_APN", "ims")
        imeisv = args.imeisv or config_loader.get("IMEISV", "4370816125816151")
        attach_type = args.attach_type
        pdp_type = args.pdp_type
        log_level = args.log_level or config_loader.get("LOG_LEVEL", "INFO")

        if hasattr(args, 'imsi') and args.imsi:
            imsi = validate_imsi(args.imsi[0], plmn)
        else:
            imsi = _resolve_start_imsi(args, config_loader, plmn)

        # The SGW-U endpoint is learned from S1AP. P-CSCF is learned from NAS
        # PCO; only an explicitly supplied --pcscf-ip overrides that value.
        pcscf_ip = args.pcscf_ip
        pcscf_port = args.pcscf_port or config_loader.get_int("PCSCF_PORT", 5060)
        ims_domain = args.ims_domain or None
        caller_phone = args.caller_phone or config_loader.get("CALLER_PHONE", "13012345679")
        callee_phone = args.callee_phone or config_loader.get("CALLEE_PHONE", "13012345678")
        skip_call = args.skip_call
        smsc_number = args.smsc or config_loader.get("SMSC_ADDR", "")
        sms_text = args.sms_text or config_loader.get("SMS_TEXT")
        sms_dest = args.sms_dest or config_loader.get("SMS_DEST")

        print(f"\n{'='*70}")
        print(f"  VoLTE IMS Session Establishment")
        print(f"{'='*70}")
        print(f"  PLMN:       {plmn} (MCC={mcc}, MNC={mnc})")
        print(f"  IMSI:       {imsi}")
        print(f"  eNB:        {enb_address}")
        print(f"  MME:        {mme_address}:{mme_port}")
        print(f"  SGW-U:      learned from S1AP")
        print(f"  P-CSCF:     {pcscf_ip or 'learned from NAS PCO'}:{pcscf_port}")
        print(f"  APN:        {apn}")
        print(f"  IMS APN:    {ims_apn}")
        print(f"  Caller:     {caller_phone}")
        print(f"  Callee:     {callee_phone}")
        print(f"  Skip Call:  {skip_call}")
        if sms_text is not None:
            print(f"  SMSC:       {smsc_number or '(unset)'}")
            print(f"  SMS Text:   {sms_text!r}")
            print(f"  SMS Dest:   {sms_dest or callee_phone}")
        print(f"{'='*70}\n")

        runner = VoLTESessionRunner(
            mcc=mcc,
            mnc=mnc,
            imsi=imsi,
            ki=ki,
            opc=opc,
            enb_address=enb_address,
            mme_address=mme_address,
            mme_port=mme_port,
            enb_id=enb_id,
            enb_cell_id=enb_cell_id,
            pcscf_ip=pcscf_ip,
            pcscf_port=pcscf_port,
            ims_domain=ims_domain,
            caller_phone=caller_phone,
            callee_phone=callee_phone,
            smsc_number=smsc_number,
            tac=tac,
            apn=apn,
            ims_apn=ims_apn,
            imeisv=imeisv,
            attach_type=attach_type,
            pdp_type=pdp_type,
            log_level=log_level,
        )
        return runner.run(skip_call=skip_call,
                          sms_text=sms_text,
                          sms_dest=sms_dest)

    except Exception as e:
        print(f"Error running VoLTE session: {e}")
        import traceback
        traceback.print_exc()
        return False


def run_4g_test(args, config_loader):
    """
    Run 4G UE registration and PDN session establishment test.
    """
    try:
        # Get configuration values from .env or use provided arguments
        network_config = config_loader.get_network_config(args.core_network)
        
        plmn = args.plmn or config_loader.get_plmn()
        mcc = plmn[:3]
        mnc = plmn[3:]
        ki = args.ki or config_loader.get("PERMANENT_KEY", "12341234123412341234123412340000")
        opc = args.opc or config_loader.get("OPC_VALUE", "71a121bb69baf3c0cc53fb5038a0131f")
        start_imsi = _resolve_start_imsi(args, config_loader, plmn)
        
        # Read 4G-specific parameters from .env (fallback to sensible defaults)
        enb_address = args.enb_address or config_loader.get("ENB_ADDRESS", "192.168.55.9")
        mme_address = args.core_address or config_loader.get_core_address()
        mme_port = args.mme_port if args.mme_port is not None else config_loader.get_int("MME_PORT", 36412)
        enb_id = args.enb_id if args.enb_id is not None else config_loader.get_int("ENB_ID", 1)
        enb_cell_id = args.enb_cell_id if args.enb_cell_id is not None else config_loader.get_int("ENB_CELL_ID", 1000000)
        tac = args.tac or config_loader.get("TAC", "000001")
        apn = args.apn or config_loader.get("APN", "internet")
        imeisv = config_loader.get("IMEISV", "4370816125816151")
        log_level = args.log_level or config_loader.get("LOG_LEVEL", "INFO")
        count = args.count if args.count is not None else config_loader.get_int("DEFAULT_SUBSCRIPTION_COUNT", 2)
        # Optional IMS second PDN: attach to the default APN first, then
        # request the IMS APN (P-CSCF discovery) once the UE is registered.
        enable_ims = config_loader.get("ENABLE_IMS", "false").lower() == "true"
        
        runner = Integrated4GGNB(
            mcc=mcc,
            mnc=mnc,
            enb_name="CoreSim-4G-eNB",
            enb_ip=enb_address,
            mme_ip=mme_address,
            mme_port=mme_port,
            enb_id=enb_id,
            enb_cell_id=enb_cell_id,
            tac=tac,
            plmn=plmn,
            ki=ki,
            opc=opc,
            apn=apn,
            imeisv=imeisv,
            number_of_ues=count,
            start_imsi=start_imsi,
            log_level=log_level,
            config_loader=config_loader,
            enable_ims=enable_ims,
        )
        
        print(f"\n{'='*60}")
        print(f"Starting Multi-UE Concurrent Registration Test (4G)")
        print(f"{'='*60}")
        print(f"Core Network: {args.core_network}")
        print(f"Number of UEs: {count}")
        print(f"eNodeB Address: {enb_address}")
        print(f"MME Address: {mme_address}:{mme_port}")
        print(f"PLMN: {plmn}")
        print(f"Starting IMSI: {start_imsi}")
        print(f"APN: {apn}")
        print(f"IMS second PDN: {'enabled' if enable_ims else 'disabled'}")
        print(f"TAC: {tac}")
        print(f"{'='*60}\n")
        
        # Start UE creation and Initial UE Message sending
        runner.run()
        
        # Wait for registration to complete
        time.sleep(2)
        
        # Monitor registration progress
        for i in range(30):
            stats = runner.get_registration_stats()
            total = stats.get('total', 0)
            registered = stats.get('registered', 0)
            pdn_connected = stats.get('pdn_connected', 0)
            if registered == total > 0:
                logger.info(f"All UEs registered")
                break
            logger.info(f"Progress: {registered}/{total} registered, {pdn_connected}/{total} EPS sessions established")
            time.sleep(2)
        
        # Final stats
        stats = runner.get_registration_stats()
        total = stats.get('total', 0)
        registered = stats.get('registered', 0)
        eps_established = stats.get('pdn_connected', 0)
        failed = total - max(registered, eps_established)
        
        # Per-UE detail
        for ue in runner.ues:
            info = ue.get_session_info()
            ipv4 = info['ipv4'] or 'N/A'
            logger.info(
                f"\u2713 UE {info['imsi']} registered, EPS session established: "
                f"IPv4={ipv4}"
            )
            for b in info['bearers']:
                if b.get('sgw_teid') is not None:
                    logger.debug(
                        f"  Bearer {b['bearer_id']}: type={b['type']}, state={b['state']}, "
                        f"SGW-TEID={_format_teid(b['sgw_teid'])}, SGW-Addr={_format_sgw_addr(b['sgw_addr'])}"
                    )
        
        # Clean summary block (matches 5G format)
        logger.info("")
        logger.info("=" * 60)
        logger.info("Test Results Summary (4G):")
        logger.info(f"  Total UEs: {total}")
        logger.info(f"  Registered: {registered}")
        logger.info(f"  EPS Sessions Established: {eps_established}")
        logger.info(f"  Failed: {failed}")
        logger.info("=" * 60)
        
        success = (registered == total and eps_established == total)
        return success
        
    except Exception as e:
        print(f"Error running 4G test: {e}")
        import traceback
        traceback.print_exc()
        return False


# Mapping of CLI option name -> .env key. Options set on the command
# line override the corresponding .env values at runtime.
_CLI_ENV_MAPPING = {
    "count": "DEFAULT_SUBSCRIPTION_COUNT",
    "core_address": "CORE_ADDRESS",
    "pyhss_address": "PYHSS_ADDRESS",
    "webui_port": "WEBUI_PORT",
    "username": "USERNAME",
    "password": "PASSWORD",
    "api_token": "API_TOKEN",
    "initial_imsi_index": "INITIAL_IMSI_INDEX",
    "start_imsi": "START_IMSI",
    "gnb_address": "GNB_ADDRESS",
    "gnb_nr_cell_id": "GNB_NR_CELL_ID",
    "slices": "SLICES",
    "dnn": "DNN",
    "enb_address": "ENB_ADDRESS",
    "apn": "APN",
    "mme_port": "MME_PORT",
    "enb_id": "ENB_ID",
    "enb_cell_id": "ENB_CELL_ID",
    "imeisv": "IMEISV",
    "plmn": "PLMN",
    "ki": "PERMANENT_KEY",
    "opc": "OPC_VALUE",
    "tac": "TAC",
    "log_level": "LOG_LEVEL",
    "gtpu_port": "GTPU_PORT",
    "ims_apn": "IMS_APN",
    "pcscf_ip": "PCSCF_IP",
    "pcscf_port": "PCSCF_PORT",
    "caller_phone": "CALLER_PHONE",
    "callee_phone": "CALLEE_PHONE",
    "smsc": "SMSC_ADDR",
    "sms_text": "SMS_TEXT",
    "sms_dest": "SMS_DEST",
}


def _build_cli_overrides(args) -> dict:
    """Build .env key overrides from explicitly set CLI options."""
    overrides = {}
    for attr, env_key in _CLI_ENV_MAPPING.items():
        value = getattr(args, attr, None)
        if value is not None:
            overrides[env_key] = str(value)
    # Tri-state IMS flag: None = keep .env ENABLE_IMS value
    if args.enable_ims is True:
        overrides["ENABLE_IMS"] = "true"
    elif args.enable_ims is False:
        overrides["ENABLE_IMS"] = "false"
    return overrides


def main():
    """Main entry point for subscription provisioning/deletion and UE testing."""
    parser = argparse.ArgumentParser(
        description="5G/4G Core Network Subscription Management and Multi-UE Testing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Provision subscriptions
  %(prog)s --count 2 --core-network free5gc
  %(prog)s --count 5 --core-network open5gs
  
  # Delete subscriptions
  %(prog)s --count 2 --core-network free5gc --delete
  %(prog)s --count 5 --core-network open5gs --delete

  # Delete ALL: PyHSS data (ims_subscriber -> subscriber -> auc -> apn) then Open5GS WebUI subscribers - ignores --count
  %(prog)s --core-network open5gs --delete-all
  
  # Run 5G test (all params from .env)
  %(prog)s --mode ue-test --core-network open5gs
  
  # Run 5G test (override gnb/core address via CLI)
  %(prog)s --mode ue-test --count 10 --core-network free5gc --gnb-address 192.168.55.9 --core-address 192.168.55.211
  
  # Run 4G test (all params from .env)
  %(prog)s --mode 4g-test --core-network open5gs
  
  # Run 4G test (override address via CLI)
  %(prog)s --mode 4g-test --count 10 --core-network open5gs --enb-address 192.168.55.9 --core-address 192.168.55.53
  
  # Run sequential 2-round registration with GTP-U encapsulation
  %(prog)s --mode seq-reg --imsi 460090000000001 460090000000002 --core-network free5gc --gnb-address 192.168.55.9 --core-address 192.168.55.211

  # Run VoNR IMS session: 5G reg + IMS PDU + SIP REGISTER + INVITE call.
  # The UPF address is learned from NGAP; full dialing options are shown.
  %(prog)s --mode vonr --core-network open5gs \\
      --plmn 46009 --imsi 460090000000001 \\
      --ki 12341234123412341234123412340000 --opc 71a121bb69baf3c0cc53fb5038a0131f \\
      --gnb-address 192.168.55.9 --core-address 192.168.55.53 \\
      --pcscf-ip 172.22.0.21 --pcscf-port 5060 \\
      --caller-phone 13012345679 --callee-phone 13012345678

  # Run VoLTE IMS session: 4G attach + default/ims PDN + SIP REGISTER.
  # The SGW-U address and TEID are learned from S1AP; P-CSCF comes from PCO.
  %(prog)s --mode volte --core-network open5gs \\
      --plmn 46099 --imsi 460990000000001 \\
      --ki 12341234123412341234123412340000 --opc 71a121bb69baf3c0cc53fb5038a0131f \\
      --enb-address 192.168.100.10 --core-address 192.168.100.11 --mme-port 36412 \\
      --apn internet --ims-apn ims --pcscf-port 5060 \\
      --caller-phone 13012345679 --callee-phone 13012345678

  # VoLTE REGISTER only (no call)
  %(prog)s --mode volte --skip-call --imsi 460990000000001

  # VoNR REGISTER only (no call)
  %(prog)s --mode vonr --skip-call --imsi 460090000000001

  # REGISTER + SMS over IMS (TS 24.341), no voice call
  %(prog)s --mode vonr --skip-call --imsi 460090000000001 --smsc 13012345600 --sms-text "Hello IMS"

  # REGISTER + VoNR call + SMS in one session
  %(prog)s --mode vonr --imsi 460090000000001 --smsc 13012345600 --sms-text "Hi" --sms-dest 13012345678

  # Run with an explicit .env file (any .env key can also be overridden via CLI)
  %(prog)s --env-file /path/to/my.env --mode ue-test --core-network open5gs
  %(prog)s --mode provision --count 5 --core-network open5gs --webui-port 9999 --username admin --password 1423
        """
    )
    
    # Operation mode
    parser.add_argument(
        "--mode", 
        help="Operation mode: 'provision', 'ue-test' (5G), '4g-test', 'seq-reg', "
             "'vonr' (5G IMS), or 'volte' (4G IMS)",
        choices=['provision', 'ue-test', '4g-test', 'seq-reg', 'vonr', 'volte'],
        default="provision"
    )
    
    parser.add_argument(
        "--env-file", 
        help="Path to a .env configuration file to use (takes precedence over cwd .env and profiles). All .env keys can additionally be overridden via CLI options", 
        type=str,
        default=None
    )
    
    # Common arguments
    parser.add_argument(
        "--count", 
        help="Number of subscriptions or UEs (default: from .env DEFAULT_SUBSCRIPTION_COUNT or 2)", 
        type=int,
        default=None
    )
    parser.add_argument(
        "--core-network", 
        help="Type of core network ('free5gc', 'open5gs', or 'custom') (default: from .env DEFAULT_CORE_NETWORK or 'free5gc')", 
        choices=['free5gc', 'open5gs', 'custom'],
        default=None
    )
    parser.add_argument(
        "--delete",
        help="Delete subscriptions instead of provisioning them (only for provision mode)",
        action="store_true",
        default=False
    )
    parser.add_argument(
        "--delete-all",
        help="Delete ALL subscriptions: first all PyHSS data in order (ims_subscriber, subscriber, auc, apn), then every Open5GS WebUI subscriber. Ignores --count, only for provision mode with open5gs",
        action="store_true",
        default=False
    )
    
    # 5G test specific arguments
    parser.add_argument(
        "--gnb-address",
        help="gNodeB IP address (default: from .env GNB_ADDRESS)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--gnb-nr-cell-id",
        help="gNodeB NR Cell ID (default: from .env GNB_NR_CELL_ID or 1)",
        type=int,
        default=None
    )
    parser.add_argument(
        "--slices",
        help="S-NSSAI slice config as JSON, e.g. '{\"SST\": 1, \"SD\": \"010203\"}' (default: from .env SLICES)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--pyhss-address",
        help="PyHSS REST API address for IMS provisioning (default: core address)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--core-address",
        help="Core network IP address for AMF/MME/WebUI (default: from .env CORE_ADDRESS)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--webui-port",
        help="WebUI API port for subscription management (default: from .env WEBUI_PORT or 9999)",
        type=int,
        default=None
    )
    parser.add_argument(
        "--username",
        help="WebUI/API login username (default: from .env USERNAME)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--password",
        help="WebUI/API login password (default: from .env PASSWORD)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--api-token",
        help="API token for core network REST API (default: from .env API_TOKEN)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--initial-imsi-index",
        help="Starting IMSI index for provisioning (default: from .env INITIAL_IMSI_INDEX or 1)",
        type=int,
        default=None
    )
    parser.add_argument(
        "--enable-ims",
        dest="enable_ims",
        help="Enable IMS (pyHSS) provisioning, overrides .env ENABLE_IMS=true",
        action="store_true",
        default=None
    )
    parser.add_argument(
        "--no-ims",
        dest="enable_ims",
        help="Disable IMS (pyHSS) provisioning, overrides .env ENABLE_IMS=false",
        action="store_false"
    )
    parser.add_argument(
        "--dnn",
        help="Data Network Name (default: from .env DNN or 'internet')",
        type=str,
        default=None
    )
    parser.add_argument(
        "--action",
        help="Action to perform after registration+PDU establishment: register (default), deregister, release-pdu, service-request",
        choices=['register', 'deregister', 'release-pdu', 'service-request'],
        default='register'
    )
    
    # 4G test specific arguments
    parser.add_argument(
        "--enb-address",
        help="eNodeB IP address (default: from .env ENB_ADDRESS)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--apn",
        help="Access Point Name for 4G (default: from .env APN or 'internet')",
        type=str,
        default=None
    )
    parser.add_argument(
        "--mme-port",
        help="MME port for 4G (default: from .env MME_PORT or 36412)",
        type=int,
        default=None
    )
    parser.add_argument(
        "--attach-type",
        help="Attach type for 4G (default: 2)",
        type=int,
        default=2
    )
    parser.add_argument(
        "--pdp-type",
        help="PDP type for 4G (default: 1)",
        type=int,
        default=1
    )
    parser.add_argument(
        "--enb-id",
        help="eNodeB ID for 4G (default: from .env ENB_ID or 1)",
        type=int,
        default=None
    )
    parser.add_argument(
        "--enb-cell-id",
        help="eNodeB Cell ID for 4G (default: from .env ENB_CELL_ID or 1000000)",
        type=int,
        default=None
    )
    parser.add_argument(
        "--imeisv",
        help="IMEISV used in 4G attach (default: from .env IMEISV)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--plmn",
        help="PLMN ID (MCC+MNC combined, e.g., 20893) (default: from .env PLMN)",
        type=str,
        default=None
    )

    # Common test arguments
    parser.add_argument(
        "--start-imsi",
        help="Starting full IMSI (15 digits: MCC+MNC+MSIN, e.g., 460090000000001). "
             "Overrides .env START_IMSI; when both are unset it is derived from "
             "INITIAL_IMSI_INDEX.",
        type=str,
        default=None
    )
    parser.add_argument(
        "--ki",
        help="Subscriber authentication key (hex string, 32 chars)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--opc",
        help="Operator ciphered variant (hex string, 32 chars)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--tac",
        help="Tracking Area Code (default: from .env TAC or '000001')",
        type=str,
        default=None
    )
    parser.add_argument(
        "--log-level",
        help="Logging level (DEBUG, INFO, WARNING, ERROR) (default: from .env LOG_LEVEL or INFO)",
        type=str,
        default=None,
        choices=['DEBUG', 'INFO', 'WARNING', 'ERROR']
    )
    parser.add_argument(
        "--profile",
        help="Named config profile (e.g., 'default', 'prod') (default: active profile)",
        type=str,
        default=None
    )
    
    # Sequential registration arguments
    parser.add_argument(
        "--imsi",
        help="List of full IMSIs (15 digits each) for seq-reg/vonr/volte mode, "
             "e.g. --imsi 460090000000001 460090000000002. Overrides .env START_IMSI; "
             "when unset, the list is derived from the resolved start IMSI plus --count.",
        nargs='+',
        type=str,
        default=None
    )
    parser.add_argument(
        "--gtpu-port",
        help="GTP-U target UDP port for encapsulated packets (default: from .env GTPU_PORT or 2152)",
        type=int,
        default=None
    )

    # VoNR/VoLTE IMS arguments. UPF and SGW-U user-plane endpoints are always
    # learned from NGAP/S1AP and have no static CLI or .env equivalent.
    parser.add_argument(
        "--pcscf-ip",
        help="Explicit P-CSCF SIP address override (VoNR default: .env PCSCF_IP; "
             "VoLTE default: NAS PCO-discovered address)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--pcscf-port",
        help="P-CSCF SIP port for VoNR (default: from .env PCSCF_PORT or 5060)",
        type=int,
        default=None
    )
    parser.add_argument(
        "--ims-domain",
        help="IMS home domain (auto-derived from PLMN if omitted)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--ims-apn",
        help="IMS APN/DNN for VoLTE (default: from .env IMS_APN or 'ims')",
        type=str,
        default=None
    )
    parser.add_argument(
        "--caller-phone",
        help="Caller phone number for VoNR/VoLTE INVITE (default: from .env CALLER_PHONE or 13012345679)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--callee-phone",
        help="Callee phone number for VoNR INVITE (default: from .env CALLEE_PHONE or 13012345678)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--skip-call",
        help="Only perform SIP REGISTER, skip VoNR INVITE call setup",
        action="store_true",
        default=False
    )
    parser.add_argument(
        "--sms-text",
        help="Send an MO SMS over IMS (TS 24.341) with this text after registration "
             "(default: from .env SMS_TEXT; omit to skip SMS)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--sms-dest",
        help="SMS recipient number / TP-DA (default: from .env SMS_DEST, else --callee-phone)",
        type=str,
        default=None
    )
    parser.add_argument(
        "--smsc",
        help="SMSC / IP-SM-GW address for SMS over IMS: a number, or a full sip:/tel: URI "
             "(default: from .env SMSC_ADDR). Used as RP-Destination-Address + SIP Request-URI",
        type=str,
        default=None
    )

    args = parser.parse_args()
    
    try:
        # Load configuration: --env-file > --profile > active profile/cwd .env;
        # explicit CLI options override individual .env values
        overrides = _build_cli_overrides(args)
        config_loader = ConfigLoader(
            env_file=args.env_file,
            profile_name=args.profile,
            overrides=overrides
        )
        
        # Resolve core network from .env DEFAULT_CORE_NETWORK when not given
        if args.core_network is None:
            args.core_network = config_loader.get("DEFAULT_CORE_NETWORK", "free5gc")
        
        if args.mode == "provision":
            count = args.count if args.count is not None else config_loader.get_int("DEFAULT_SUBSCRIPTION_COUNT", 2)
            success = provision_subscriptions(count, args.core_network, args.delete, args.delete_all, config_loader)
            if not success:
                sys.exit(1)
                    
        elif args.mode == "ue-test":
            gnb_addr = args.gnb_address or config_loader.get("GNB_ADDRESS")
            core_addr = args.core_address or config_loader.get_core_address()
            if not gnb_addr or not core_addr:
                print("Error: gNodeB and core network addresses required for ue-test mode")
                print("  Set via CLI: --gnb-address X.X.X.X --core-address Y.Y.Y.Y")
                print("  Or in .env:  GNB_ADDRESS=X.X.X.X  CORE_ADDRESS=Y.Y.Y.Y")
                sys.exit(1)
            
            success = run_5g_test(args, config_loader)
            
            if success:
                print("\n✓ Multi-UE 5G test completed successfully!")
            else:
                print("\n✗ Multi-UE 5G test failed or partially failed.")
                sys.exit(1)

        elif args.mode == "4g-test":
            success = run_4g_test(args, config_loader)
                    
            if success:
                print("\n\u2713 Multi-UE 4G test completed successfully!")
            else:
                print("\n\u2717 Multi-UE 4G test failed or partially failed.")
                sys.exit(1)
        
        elif args.mode == "seq-reg":
            success = run_seq_reg(args, config_loader)
                    
            if success:
                print("\n\u2713 Sequential registration with GTP-U encapsulation completed!")
            else:
                print("\n\u2717 Sequential registration failed or partially failed.")
                sys.exit(1)

        elif args.mode == "vonr":
            success = run_vonr(args, config_loader)

            if success:
                print("\n\u2713 VoNR IMS session establishment completed!")
            else:
                print("\n\u2717 VoNR IMS session failed or partially completed.")
                sys.exit(1)

        elif args.mode == "volte":
            success = run_volte(args, config_loader)

            if success:
                print("\n\u2713 VoLTE IMS session establishment completed!")
            else:
                print("\n\u2717 VoLTE IMS session failed or partially completed.")
                sys.exit(1)
            
    except FileNotFoundError as e:
        print(f"Configuration error: {e}")
        sys.exit(1)
    except ImportError as e:
        print(f"Import error: {e}")
        print("\nPlease install required dependencies:")
        print("  cd /root/5gc/CoreSimRunner && bash setup.sh")
        print("\nOr manually install:")
        print("  pip3 install pycrate-asn1dir pycrate-mobile CryptoMobile pycryptodome loguru tqdm")
        sys.exit(1)
    except Exception as e:
        print(f"Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
