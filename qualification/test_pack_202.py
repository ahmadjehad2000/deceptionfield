import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from django.test import TestCase, override_settings

from deceptionfield.models import Change, PackInstallation, Sensor, Site
from deceptionfield.packs import command


class SignedPackTests(TestCase):
    def test_scope_tamper_budget_generation_and_idempotency(self):
        site = Site.objects.create(name="lab")
        Sensor.objects.create(name="archive", site=site, credential="fixture")
        example = Path(__file__).resolve().parents[1] / "examples/pack/document.json"
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = Ed25519PrivateKey.generate()
            (root / "publisher.pem").write_bytes(key.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            file = root / "pack.json"
            sig = root / "pack.sig"
            def sign(payload):
                file.write_bytes(payload)
                sig.write_bytes(key.sign(payload))
            original = example.read_bytes()
            sign(original)
            args = SimpleNamespace(site="lab", sensor="archive", key="finance", file=file, signature=sig,
                                   operation="preview", generation=0)
            with override_settings(CONFIG_PATH=root / "manager.toml", CONFIG={"pack_keys": {"lab": {"finance": "publisher.pem"}}}):
                self.assertEqual(command(args, "operator")["generation"], 0)
                args.site = "other"
                with self.assertRaisesRegex(ValueError, "approved"):
                    command(args, "operator")
                args.site = "lab"
                file.write_bytes(original + b" ")
                with self.assertRaisesRegex(ValueError, "signature"):
                    command(args, "operator")
                pack = json.loads(original)
                pack["budget"]["synthetic_bytes"] = 1
                sign(json.dumps(pack).encode())
                with self.assertRaisesRegex(ValueError, "budget"):
                    command(args, "operator")
                sign(original)
                args.operation, args.generation = "apply", 9
                with self.assertRaisesRegex(ValueError, "changed"):
                    command(args, "operator")
                self.assertFalse(PackInstallation.objects.exists())
                args.generation = 0
                result = command(args, "operator")
                self.assertEqual(command(args, "operator"), result)
                self.assertEqual(Change.objects.count(), 1)
                self.assertEqual(bytes(PackInstallation.objects.get().signed_bytes), original)
                sign(original + b" ")
                with self.assertRaisesRegex(ValueError, "different signed bytes"):
                    command(args, "operator")
