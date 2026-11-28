import asyncio
from datetime import timedelta
from ipaddress import ip_address
import json
from pathlib import Path
import secrets
import socket
import ssl
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from django.test import TestCase
from django.utils import timezone
import httpx

from deceptionfield.models import Finding, Observation, Revision, Sensor, Site
from deceptionfield.sensor import Engine
from deceptionfield.services import digest


def tls_fixture(directory, now):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "isolated fixture")])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    (directory / "tls.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (directory / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return ssl.create_default_context(cafile=str(directory / "tls.pem"))


class IsolatedCredentialTests(TestCase):
    def test_real_tls_challenge_use_scanner_exception_and_replay(self):
        now = timezone.now()
        token = "dfdecoy_" + secrets.token_hex(32)
        sensor_key = secrets.token_hex(32)
        site = Site.objects.create(name="lab")
        sensor = Sensor.objects.create(name="documents", site=site, credential=digest(sensor_key))
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        manifest = {"schema_version": 1, "sensor": sensor.pk, "site": site.pk,
                    "assets": {"invoice": "Synthetic invoice register"}, "listeners": [
                        {"id": "documents", "protocol": "https", "port": port, "peer_topology": "direct"}],
                    "placements": [{"id": "archive", "path": "/archive", "title": "Archive", "listener": "documents",
                                    "asset": "invoice", "owner": "Finance", "audience": "restricted",
                                    "credential_digest": digest(token), "expires": (now + timedelta(hours=1)).isoformat()}],
                    "exceptions": [{"placement": "archive", "peer": "127.0.0.1", "reason": "known preview",
                                    "owner": "SOC", "start": (now - timedelta(hours=1)).isoformat(),
                                    "expires": (now + timedelta(hours=1)).isoformat()}]}
        rev = Revision.objects.create(sensor=sensor, digest=digest(json.dumps(manifest)), manifest=manifest)
        sensor.desired = rev
        sensor.save()
        auth = {"Authorization": "Bearer " + sensor_key}
        report = dict(contract=3, listeners={}, reached={}, backlog=0, stored=None, ack=None, loss=None)
        self.assertIsNone(self.client.post("/wire/sync/", report, content_type="application/json", headers=auth).json()["manifest"])
        report["contract"] = 4
        desired = self.client.post("/wire/sync/", report, content_type="application/json", headers=auth).json()

        async def exercise(directory):
            context = tls_fixture(directory, now)
            runtime = Engine({"spool": "spool.db", "cert": "tls.pem", "key": "tls.key"}, directory)
            try:
                await runtime.reconcile(desired)
                async with httpx.AsyncClient(verify=context, trust_env=False) as client:
                    url = f"https://127.0.0.1:{port}/archive"
                    self.assertEqual((await client.head(url)).status_code, 401)
                    self.assertEqual((await client.get(url, headers={"Authorization": "Bearer unrelated"})).status_code, 401)
                    served = await client.get(url, headers={"Authorization": "Bearer " + token})
                    self.assertEqual((served.status_code, served.text), (200, "Synthetic invoice register"))
                rows = [row[0] for row in runtime.spool.db.execute("SELECT body FROM pending ORDER BY rowid")]
                self.assertNotIn(token, "".join(rows))
                self.assertNotIn("unrelated", "".join(rows))
                return list(map(json.loads, rows))
            finally:
                await runtime.reconcile({})
                runtime.spool.db.close()

        with TemporaryDirectory() as tmp:
            events = asyncio.run(exercise(Path(tmp)))
        self.assertEqual([e["outcome"] for e in events], ["challenge", "challenge", "synthetic use"])
        for _ in range(2):
            result = self.client.post("/wire/events/", {"events": events}, content_type="application/json", headers=auth)
            self.assertEqual(result.status_code, 200, result.content)
        self.assertEqual(Observation.objects.count(), 3)
        finding = Finding.objects.get()
        self.assertEqual((finding.rule, finding.evidence.exception), ("isolated-credential-use", ""))
