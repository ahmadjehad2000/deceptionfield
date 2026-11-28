"""Safety envelope for externally signed recovery admission checkpoints."""
from datetime import datetime, timedelta, timezone
import hashlib
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

from deceptionfield import restore_gate as gate


class GateTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo)
        self.now = datetime.now(timezone.utc)
        self.registers = {"deceptionfield_sensor":{"rows":1,"sha256":"a"*64}}
        self.read = lambda: ("fixture",self.registers)
        self.doc = gate.capture(17,self.now,self.read)
        self.sig = self.key.sign(self.doc)
        self.digest = hashlib.sha256(self.doc).hexdigest()

    def check(self, **overrides):
        options = dict(data=self.doc,sig=self.sig,key_data=self.public,expected_digest=self.digest,sequence=17,
                       max_age=120,now=self.now,read=self.read)
        return gate.verify(**(options|overrides))

    def test_exact_authority_and_latest_checkpoint(self):
        self.assertEqual(self.check()["decision"],"matched")
        other = Ed25519PrivateKey.generate()
        with self.assertRaises(InvalidSignature):
            self.check(sig=other.sign(self.doc))
        for options in ({"sequence":18}, {"expected_digest":"0"*64},{"data":self.doc+b" "},
                        {"read":lambda:("another",self.registers)}):
            with self.assertRaises(gate.GateError):
                self.check(**options)

    def test_expired_and_future_evidence(self):
        for now in (self.now+timedelta(seconds=121),self.now-timedelta(seconds=1)):
            with self.assertRaises(gate.GateError):
                self.check(now=now)

    def test_changed_state_and_missing_register(self):
        with self.assertRaisesRegex(gate.GateError,"deceptionfield_sensor"):
            self.check(read=lambda:("fixture",{"deceptionfield_sensor":{"rows":1,"sha256":"b"*64}}))
        with self.assertRaisesRegex(gate.GateError,"register set"):
            self.check(read=lambda:("fixture",{}))
