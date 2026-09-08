"""
Import smoke test for every third-party and project module CoreSimRunner needs.

This is the fastest way to tell a broken environment from a broken test run: if
a dependency is missing or the project layout moves, these fail first, and each
failure names the module that could not be loaded.

The previous version of this file did all of its work at module level and called
sys.exit(1) on the first failure. pytest imports test modules during collection,
so the SystemExit escaped into the collector and aborted the whole session with
"INTERNALERROR" - taking every other test in extras/tests/ down with it, and
reporting a path under a non-existent tests/ directory because extras/ has no
__init__.py. The checks now live in test methods, where a failure is an
assertion naming the module rather than a process exit, and all of them run
instead of stopping at the first.

Usage:
    python3 -m pytest extras/tests/test_imports.py -q
    python3 extras/tests/test_imports.py
"""

import importlib
import os
import sys
import unittest

# Every path here is derived from __file__ rather than from the working
# directory. pytest inserts the first ancestor directory that lacks an
# __init__.py - for this file that is extras/, never the repository root - so
# relying on the cwd only appears to work when pytest is invoked as
# `python3 -m pytest`, which happens to put the cwd on sys.path as well.
#
#   <repo root>           config/, .env, coresim_runner.py, setup.py
#   <repo root>/runner    config_loader.py, ue_test_runner.py,
#                         sequential_reg_runner.py  (coresimrunner.runner)
#   <repo root>/integration   NGAP/NAS message handlers, UE and gNB simulators
_HERE = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
_INTEGRATION = os.path.join(_REPO_ROOT, "integration")
_RUNNER = os.path.join(_REPO_ROOT, "runner")

# The repository root's parent goes on the path too: that is what makes
# `import coresimrunner...` resolve to this checkout instead of to whatever
# copy happens to be installed in site-packages.
for _p in (_HERE, _INTEGRATION, _REPO_ROOT, os.path.dirname(_REPO_ROOT)):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

# pycrate and CryptoMobile are vendored outside the repository. CryptoMobile is
# not on PyPI, so a checkout that has not installed it still needs this.
WORKSPACE_ROOT = os.environ.get("CORESIM_WORKSPACE_ROOT", "/root")
for _vendored in ("pycrate", "CryptoMobile"):
    _p = os.path.join(WORKSPACE_ROOT, _vendored)
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)


def import_from(module_name, *symbols):
    """Import a module and check the names the project actually uses exist.

    Importing alone is a weak check: a module that still loads after a bad
    merge lost a class imports cleanly too. Asking for the specific symbols
    catches that, and keeps this test honest about what it verified.
    """
    module = importlib.import_module(module_name)
    for name in symbols:
        if hasattr(module, name):
            continue
        # pycrate exposes NGAP_PDU_Descriptions as a submodule that the package
        # __init__ does not bind as an attribute, so try importing it directly
        # before declaring it missing.
        try:
            importlib.import_module(module_name + "." + name)
        except ImportError:
            raise AssertionError(f"{module_name} imported but has no {name!r}")
    return module


class BootstrapTest(unittest.TestCase):

    def test_repo_root_and_integration_are_on_sys_path(self):
        for path in (_REPO_ROOT, _INTEGRATION, _HERE):
            self.assertIn(path, sys.path, f"{path} was not added to sys.path")
            self.assertTrue(os.path.isdir(path), f"{path} does not exist")

    def test_both_import_styles_resolve(self):
        """`integrated_messages` and `integration.integrated_messages` both load.

        extras/tests/ mixes the two styles - test_basic_ue.py uses the bare
        name, test_ue_functionality.py the qualified one - so the bootstrap has
        to support both rather than pick a side.

        They are deliberately NOT asserted to be the same module object, and
        cannot be: Python keys sys.modules by name, so importing one file under
        two names executes it twice and yields two independent modules with two
        distinct enum classes. Worth knowing when touching this project - an
        isinstance() check or an `is` comparison between a ProcedureCode from
        one style and one from the other will fail even though both are "the
        same" enum. What must hold is that the two copies agree in content.
        """
        flat = importlib.import_module("integrated_messages")
        qualified = importlib.import_module("integration.integrated_messages")
        self.assertIsNot(flat, qualified,
                         "expected two module objects, one per import name")
        # Compared after normalisation. Sibling modules in this directory
        # insert their own repo-root path with os.path.join(.., "..", "..")
        # and no abspath, so depending on what ran first the same file can be
        # reported as .../integration/x.py or .../extras/tests/../../
        # integration/x.py. That is one file reached by two spellings, not the
        # shadowing this check is looking for.
        self.assertEqual(os.path.abspath(flat.__file__),
                         os.path.abspath(qualified.__file__),
                         "the two names resolved to different files, so one is "
                         "shadowed by an installed or duplicated copy")
        for enum_name in ("ProcedureCode", "MessageType"):
            self.assertEqual(
                [m.name for m in getattr(flat, enum_name)],
                [m.name for m in getattr(qualified, enum_name)],
                f"{enum_name} members differ between the two import styles")

    def test_installed_package_is_importable(self):
        """`import coresimrunner` resolves, and agrees with the source tree.

        coresimrunner is installed as a real copy rather than an editable
        install, so the repo root and the installed package are separate files
        kept in sync by hand. Forgetting that sync is the easiest mistake to
        make here and the hardest to notice: a run through coresim_runner.py
        then silently executes the old code, so the live result no longer
        matches the file being edited. A checkout with no install at all is
        still a valid place to edit, so that case skips instead of failing.
        """
        try:
            import coresimrunner.ims.vonr_session as installed_module
        except ImportError:
            self.skipTest("coresimrunner is not installed in site-packages")
        self.assertTrue(os.path.isfile(installed_module.__file__),
                        f"{installed_module.__file__} does not exist")
        source = os.path.join(_REPO_ROOT, "ims", "vonr_session.py")
        self.assertTrue(os.path.isfile(source), f"{source} is missing")
        if os.path.abspath(source) != os.path.abspath(installed_module.__file__):
            with open(source, "rb") as a, open(installed_module.__file__, "rb") as b:
                self.assertEqual(a.read(), b.read(),
                    "ims/vonr_session.py in the repo differs from the installed "
                    "copy - the edit has not been synced to dist-packages, so a "
                    "run via coresim_runner.py would not use it")


class ThirdPartyDependencyTest(unittest.TestCase):

    def test_pycrate_asn1dir_ngap(self):
        import_from("pycrate_asn1dir.NGAP", "NGAP_PDU_Descriptions")

    def test_pycrate_mobile_nas(self):
        import_from("pycrate_mobile.TS24501_FGMM", "FGMMRegistrationRequest")

    def test_cryptomobile_milenage(self):
        import_from("CryptoMobile.Milenage", "Milenage")

    def test_pycryptodome_aes(self):
        import_from("Crypto.Cipher", "AES")

    def test_loguru(self):
        import_from("loguru", "logger")

    def test_tqdm(self):
        import_from("tqdm", "tqdm")


class ProjectModuleTest(unittest.TestCase):
    # The project's own modules. These are the checks that break when a
    # directory moves, which is exactly what happened when the three runner
    # modules were relocated into the coresimrunner.runner subpackage: the bare
    # `ue_test_runner` import below had to become qualified, and a stale
    # copy left behind in site-packages would otherwise keep answering to the
    # old name.

    def test_integrated_messages(self):
        module = import_from("integrated_messages", "ProcedureCode", "MessageType")
        self.assertTrue(len(module.ProcedureCode) > 0, "ProcedureCode has no members")
        self.assertTrue(len(module.MessageType) > 0, "MessageType has no members")

    def test_integrated_ue(self):
        import_from("integrated_ue", "IntegratedUE")

    def test_integrated_gnb(self):
        import_from("integrated_gnb", "IntegratedGNB")

    def test_ue_test_runner(self):
        import_from("coresimrunner.runner.ue_test_runner", "UETestRunner")

    def test_runner_subpackage(self):
        """The three modules that live in coresimrunner/runner/.

        config_loader resolves .env and config/ relative to the package
        directory, so moving it a level deeper would silently change where
        those are looked for. _PACKAGE_DIR must still name the package root and
        not runner/, otherwise the bundled-.env fallback and the profiles
        directory both point somewhere new.
        """
        import_from("coresimrunner.runner.config_loader", "ConfigLoader")
        import_from("coresimrunner.runner.sequential_reg_runner",
                    "SequentialRegRunner")
        self.assertTrue(os.path.isdir(_RUNNER), f"{_RUNNER} does not exist")
        config_loader = importlib.import_module(
            "coresimrunner.runner.config_loader")
        self.assertEqual(config_loader._PACKAGE_DIR, _REPO_ROOT,
                         "_PACKAGE_DIR should be the coresimrunner package "
                         "directory, not the runner/ subdirectory, or the "
                         "bundled .env fallback resolves to the wrong place")

    def test_ims_vonr_session(self):
        """The VoNR session module, including the RTP media path.

        Not part of the original ten, but this is the module the VoNR runs
        exercise and it is the one most often edited, so an import failure here
        is the one most worth catching before a live run against the core.
        """
        module = import_from("ims.vonr_session", "GtpUTunnel", "VoNRSessionRunner",
                             "parse_sdp_media", "build_rtp_packet",
                             "build_amr_sid_payload", "parse_sip_response")
        self.assertTrue(hasattr(module.GtpUTunnel, "send_rtp"))
        self.assertTrue(hasattr(module.GtpUTunnel, "start_media"))
        self.assertTrue(hasattr(module.GtpUTunnel, "stop_media"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
