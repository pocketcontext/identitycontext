"""Synthetic stand-in for OCI only, for isolated tests; never part of the image.

Installed as docker/signer.py beside the real signer copied to docker/signer_impl.py.
The real supervisor, daemon, socket protocol, client and claim validation run;
only the KMS clients are replaced. The signature is a fixed synthetic value.
"""
import base64
import importlib.util
import os
from pathlib import Path
import sys
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location('identity_signer', Path(__file__).with_name('signer_impl.py'))
real = importlib.util.module_from_spec(spec)
spec.loader.exec_module(real)

if sys.argv[1:] == ['daemon']:
    os.environ.setdefault('IDENTITYCONTEXT_KMS_KEY_ID', 'synthetic-key')
    os.environ.setdefault('IDENTITYCONTEXT_KMS_KEY_VERSION_ID', 'synthetic-version')
    sys.modules['oci'] = SimpleNamespace(key_management=SimpleNamespace(models=SimpleNamespace(
        SignDataDetails=lambda **kwargs: SimpleNamespace(**kwargs))))

    class Crypto:
        def sign(self, details):
            return SimpleNamespace(data=SimpleNamespace(key_version_id=details.key_version_id,
                                                        signature=base64.b64encode(b'\0' * 384).decode()))

    real.clients = lambda: ([Crypto() for _ in range(real.KMS_CONCURRENCY)], SimpleNamespace())
    real.jwks = lambda management: {'keys': []}

sys.exit(real.main())
