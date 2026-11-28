"""Run only in the documented private network namespace with 10.1.3.9 assigned to lo."""
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import sqlite3
import ssl
import subprocess
from threading import Thread
import time

from django.utils import timezone
from .test_delivery_202 import DeliveryContractTests
from deceptionfield.export import work
from deceptionfield.models import Delivery
from deceptionfield.webhook_contract import initialize_inbox, receive, MAX_BODY


class LiveReceiver(DeliveryContractTests):
    def test_site_authorized_tls_receiver(self):
        self.install_webhook()
        cert, private = self.base/"receiver.pem", self.base/"receiver.key"
        subprocess.run(["openssl","req","-new","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=fixture-receiver",
                        "-addext","subjectAltName=IP:10.1.3.9","-days","1","-keyout",str(private),"-out",str(cert)],
                       check=True, capture_output=True)
        self.profile["ca_file"] = cert.name
        inbox = self.base/"receiver.db"
        key = self.key
        receipts = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                size = int(self.headers.get("Content-Length",0))
                if self.path != "/inbox" or not 1 <= size <= MAX_BODY:
                    self.send_error(400)
                    return
                with closing(sqlite3.connect(inbox)) as db:
                    initialize_inbox(db)
                    ack = receive(db,key,"fixture","receiver",self.headers,self.rfile.read(size),int(time.time()))
                receipts.append(dict(tls=self.connection.version(), delivery_key=ack["Idempotency-Key"],
                                     sha256=ack["X-DF-Receipt-SHA256"]))
                # Commit then deliberately omit the acknowledgment header once.
                self.send_response(204)
                if len(receipts)>1:
                    for k,v in ack.items():
                        self.send_header(k,v)
                self.end_headers()
        with HTTPServer(("10.1.3.9",443),Handler) as server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert,private)
            server.socket = context.wrap_socket(server.socket,server_side=True)
            thread = Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                self.assertEqual(self.submit(self.event).status_code,200)
                self.assertEqual(work(),1)
                job=Delivery.objects.get()
                self.assertEqual(job.state,"delayed")
                Delivery.objects.filter(pk=job.pk).update(due=timezone.now())
                self.assertEqual(work(),1)
                job.refresh_from_db()
                self.assertEqual(job.state,"acknowledged")
                with closing(sqlite3.connect(inbox)) as db:
                    stored=db.execute("SELECT body FROM webhook_inbox").fetchall()
                self.assertEqual(len(stored),1)
                self.assertEqual(json.loads(stored[0][0])["event_id"],str(self.event["id"]))
                self.assertEqual(receipts[0],receipts[1])
                Path(os.environ["DF_RECEIVER_EVIDENCE"]).write_text(json.dumps(dict(
                    peer="explicitly approved private IP inside loopback-only namespace", state=job.state,
                    attempts=job.attempts,receiver_rows=len(stored),event_id=self.event["id"],receipts=receipts),indent=2))
            finally:
                server.shutdown()
                thread.join(5)
