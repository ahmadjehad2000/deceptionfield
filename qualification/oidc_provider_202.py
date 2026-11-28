"""Real Keycloak realm and signed installed manager through loopback HTTPS and private PostgreSQL IPC."""
import argparse
from contextlib import contextmanager
import hashlib
import hmac
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4
from wsgiref.simple_server import make_server, WSGIRequestHandler
import zipfile

import requests
from enterprise_identity import certificate, client, Form, realm

IMAGE = "quay.io/keycloak/keycloak@sha256:7e66a96e4739239070aeaf72e4c5decf0f7f682cfc725b9f7ea2b336eaba38b3"


def checked(*args, **options):
    return subprocess.run(args, check=True, capture_output=True, **options)


class SilentTLSHandler(WSGIRequestHandler):
    def log_message(self, *args):
        pass

    def get_environ(self):
        env = super().get_environ()
        env["HTTPS"] = "on"
        return env


class OTPForm(HTMLParser):
    action = None
    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "form" and fields.get("id") == "kc-otp-login-form":
            self.action = fields["action"]


@contextmanager
def database(root, pg):
    secret = secrets.token_urlsafe(32)
    (root / "password").write_text(secret)
    checked(pg/"initdb","-D",root/"db","-U","oidcqa","--auth=scram-sha-256","--encoding=UTF8","--pwfile",root/"password")
    checked(pg/"pg_ctl","-D",root/"db","-l",root/"pg.log","-o",f"-h '' -k {root} -p 55489","-w","start")
    try:
        yield
    finally:
        checked(pg/"pg_ctl","-D",root/"db","-m","fast","-w","stop")


def walk(origin, issuer, ca, username, password, seed=None):
    session = client(ca)
    response = session.get(origin + "/organization/login/", allow_redirects=False, timeout=8)
    auth = response.headers["Location"]
    assert auth.startswith(issuer + "/protocol/openid-connect/auth?")
    query = parse_qs(urlsplit(auth).query)
    assert query["code_challenge_method"] == ["S256"] and query["state"] and query["nonce"]
    page = Form()
    page.feed(session.get(auth, timeout=8).text)
    assert page.action.startswith(issuer + "/")
    reply = session.post(page.action, data=dict(username=username,password=password), allow_redirects=False, timeout=8)
    if seed:
        otp = OTPForm()
        otp.feed(reply.text)
        assert reply.status_code == 200 and otp.action and otp.action.startswith(issuer + "/")
        rejected = session.post(otp.action, data={"otp":"not-a-code"}, allow_redirects=False, timeout=8)
        retry = OTPForm()
        retry.feed(rejected.text)
        assert rejected.status_code == 200 and retry.action and retry.action.startswith(issuer + "/")
        mac = hmac.digest(seed.encode(),struct.pack(">Q",int(time.time())//30),"sha1")
        offset = mac[-1] & 15
        value = (int.from_bytes(mac[offset:offset+4],"big") & 0x7fffffff) % 1000000
        reply = session.post(retry.action, data={"otp":f"{value:06d}"}, allow_redirects=False, timeout=8)
    callback = reply.headers.get("Location","")
    assert callback.startswith(origin + "/organization/callback/?") and "code" in parse_qs(urlsplit(callback).query)
    admitted = session.get(callback, allow_redirects=False, timeout=8)
    return session, admitted.status_code, callback


def exercise(root, pg, bundle, report):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    public = load_pem_public_key((bundle/"release.pub").read_bytes())
    assert hashlib.sha256(public.public_bytes_raw()).hexdigest() == "7421c713edda18b2f1d235c45c3fcfa109a56f941824e5af888fdb5f6f96588f"
    sums = (bundle/"SHA256SUMS").read_bytes()
    public.verify((bundle/"SHA256SUMS.sig").read_bytes(), sums)
    product = __import__("deceptionfield")
    wheel, = bundle.glob("*.whl")
    assert hashlib.sha256(wheel.read_bytes()).hexdigest() + "  " + wheel.name in sums.decode().splitlines()
    directory = Path(product.__file__).resolve().parent.parent
    with zipfile.ZipFile(wheel) as z:
        members = [p for p in z.namelist() if p.startswith("deceptionfield/") and not p.endswith("/")]
        assert members and all((directory/p).read_bytes() == z.read(p) for p in members)
    name = "df202-oidc-" + uuid4().hex[:12]
    with socket.socket() as picker:
        picker.bind(("127.0.0.1",0))
        port = picker.getsockname()[1]
    origin = f"https://127.0.0.1:{port}"
    issuer_dir, manager = root/"issuer", root/"manager"
    issuer_dir.mkdir()
    manager.mkdir()
    # Allocate a private Docker network, then use an explicitly reserved address.
    import ipaddress
    subnet = ipaddress.ip_network("10.249.203.0/28")
    routes = json.loads(checked("ip","-json","route","show").stdout)
    assert not any(subnet.overlaps(ipaddress.ip_network(r["dst"], strict=False)) for r in routes if r.get("dst") not in (None,"default"))
    checked("docker","network","create","--internal","--subnet",str(subnet),name)
    try:
        network = json.loads(checked("docker","network","inspect",name).stdout)[0]
        subnet = ipaddress.ip_network(network["IPAM"]["Config"][0]["Subnet"])
        address = str(subnet[4])
        issuer = f"https://{address}:8443/realms/pilot"
        cert = certificate(issuer_dir,address)
        edge = certificate(manager,"127.0.0.1")
        subject, password, client_secret = realm(issuer_dir, origin)
        path = issuer_dir/"pilot-realm.json"
        profile = json.loads(path.read_bytes())
        seed = secrets.token_urlsafe(20)
        profile["users"][0]["credentials"].append(dict(type="otp",userLabel="QA authenticator",
            secretData=json.dumps({"value":seed}),credentialData=json.dumps(dict(subType="totp",algorithm="HmacSHA1",digits=6,period=30))))
        path.chmod(0o600)
        path.write_text(json.dumps(profile))
        path.chmod(0o444)
        argv = ["docker","run","-d","--pull=never","--name",name,"--network",name,"--ip",address,
                "--memory=768m","--cpus=1.5","--pids-limit=256","--log-driver","none"]
        for src, dst in ((cert,"/tls/cert"),(issuer_dir/"tls.key","/tls/key"),(path,"/opt/keycloak/data/import/pilot-realm.json")):
            argv.extend(["-v",f"{src}:{dst}:ro"])
        checked(*argv,IMAGE,"start-dev","--import-realm","--http-enabled=false","--https-certificate-file=/tls/cert",
                "--https-certificate-key-file=/tls/key","--hostname=" + issuer.split("/realms/")[0])
        try:
            assert not json.loads(checked("docker","inspect",name).stdout)[0]["HostConfig"]["PortBindings"]
            ca = manager/"ca.pem"
            ca.write_bytes(cert.read_bytes()+edge.read_bytes())
            session = client(ca)
            deadline = time.monotonic() + 120
            while True:
                try:
                    if session.get(issuer+"/.well-known/openid-configuration", timeout=2).json()["issuer"] == issuer:
                        break
                except (requests.RequestException, ValueError, KeyError):
                    pass
                if time.monotonic() >= deadline:
                    raise RuntimeError("Keycloak discovery never became ready")
                time.sleep(.5)
            (manager/"secret").write_text(secrets.token_urlsafe(48))
            (manager/"client").write_text(client_secret)
            cfg = manager/"manager.toml"
            cfg.write_text(f'''hosts=["127.0.0.1"]
secure_cookies=true
secret_file="secret"
[postgres]
host="{root}"
port=55489
name="postgres"
user="oidcqa"
password_file="../password"
[organization]
issuer="{issuer}"
client_id="rf-lab"
secret_file="client"
redirect_uri="{origin}/organization/callback/"
[organization.subjects]
"{subject}"="reviewer"
''')
            os.environ.update(DJANGO_SETTINGS_MODULE="deceptionfield.settings",DECEPTIONFIELD_CONFIG=str(cfg),REQUESTS_CA_BUNDLE=str(ca))
            with database(root, pg):
                checked(Path(sys.executable).with_name("deceptionfield"),"--config",cfg,"migrate")
                import django
                django.setup()
                from django.contrib.auth import get_user_model
                from django.core.wsgi import get_wsgi_application
                from deceptionfield.models import Membership, Sensor, Site
                a,b = [Site.objects.create(pk=n) for n in ("blue","green")]
                user = get_user_model().objects.create_user(username="reviewer")
                Membership.objects.create(site=a,user=user,role="analyst")
                for site in (a,b):
                    Sensor.objects.create(pk=f"{site.pk}-sensor",site=site,credential=secrets.token_hex(32))
                with make_server("127.0.0.1",port,get_wsgi_application(),handler_class=SilentTLSHandler) as server:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(edge,manager/"tls.key")
                    server.socket = context.wrap_socket(server.socket,server_side=True)
                    thread = threading.Thread(target=server.serve_forever,daemon=True)
                    thread.start()
                    try:
                        analyst, mapped, cb = walk(origin,issuer,ca,"mapped",password,seed)
                        assert mapped == 302 and any(c.secure for c in analyst.cookies if c.name=="sessionid")
                        view = analyst.get(origin+"/api/v1/sensors/", timeout=8)
                        assert view.status_code==200 and "blue-sensor" in view.text and "green-sensor" not in view.text
                        replay = analyst.get(cb,allow_redirects=False,timeout=8).status_code
                        other, denied, _ = walk(origin,issuer,ca,"unmapped",password)
                        assert replay==denied==403 and other.get(origin+"/api/v1/sensors/",timeout=8).status_code==401
                    finally:
                        server.shutdown()
                        thread.join(timeout=4)
        finally:
            checked("docker","rm","-fv",name)
    finally:
        checked("docker","network","rm",name)
    result = dict(result="PASS",wheel_sha256=hashlib.sha256(wheel.read_bytes()).hexdigest(),matching_product_members=len(members),
                  provider="Keycloak 26.8.2",image=IMAGE,private_issuer=True,public_ports=0,pkce="S256",
                  mapped_login=mapped,unmapped_login=denied,consumed_callback=replay,valid_totp_accepted=True,invalid_totp_denied=True,
                  site_scoping="blue-sensor visible; green-sensor absent",database="SCRAM over private Unix socket",
                  limitations="Dedicated local provider. Site-specific IdP policy, sensitive-action step-up, Jira and GCP remain outside this exercise.")
    report.write_text(json.dumps(result,indent=2)+"\n")


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument("postgres_bin",type=Path)
    cli.add_argument("signed_bundle",type=Path)
    cli.add_argument("result",type=Path)
    args=cli.parse_args()
    if os.geteuid()==0 or args.result.exists():
        cli.error("Use an unprivileged lab account and a fresh receipt path")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="df202-oidc-") as tmp:
        exercise(Path(tmp),args.postgres_bin,args.signed_bundle.resolve(),args.result)

