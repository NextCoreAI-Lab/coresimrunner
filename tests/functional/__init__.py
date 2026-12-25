"""End-to-end functional tests for the coresimrunner CLI.

These tests drive the real ``coresim_runner.py`` against a live core
network deployment (Docker). Every test auto-detects which core is
running and skips itself when the deployment it needs is not up, so the
suite is safe to run against any lab state:

- ``test_provision.py``        subscription management (WebUI/Webconsole)
- ``test_ue_registration.py``  5G registration + PDU sessions
- ``test_vonr_ims.py``         IMS SIP registration and SMS over IMS
- ``test_seqreg.py``           sequential 2-round registration over GTP-U
- ``test_4g.py``               4G attach + VoLTE (needs an EPC deployment)
"""
