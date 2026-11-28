"""Disposable Keycloak realm and HTTPS form checks for enterprise_recovery.py."""
import json
from html.parser import HTMLParser
import secrets
import subprocess
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import requests


class Form(HTMLParser):
    action = None

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if tag == "form" and fields.get("id") == "kc-form-login":
            self.action = fields["action"]


def certificate(directory, address):
    key, cert = (directory / filename for filename in ("tls.key", "tls.crt"))
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-keyout", key, "-out", cert, "-subj", "/CN=Disposable lab endpoint",
                    "-addext", f"subjectAltName=IP:{address}"], check=True, capture_output=True)
    # The enclosing lab directory is mode 0700. Share only the necessary
    # individual file with the corresponding container's unprivileged UID.
    key.chmod(0o444)
    cert.chmod(0o444)
    return cert


def realm(directory, origin):
    subject = str(uuid4())
    password, secret = (secrets.token_urlsafe(32) for _ in range(2))
    users = [{"id": uid, "username": name, "enabled": True, "emailVerified": True,
              "firstName": "Lab", "lastName": "Account", "email": f"{name}@example.invalid",
              "credentials": [{"type": "password", "value": password, "temporary": False}]}
             for uid, name in [(subject, "mapped"), (str(uuid4()), "unmapped")]]
    config = {"realm": "pilot", "enabled": True, "sslRequired": "all", "users": users,
              "clients": [{"clientId": "rf-lab", "secret": secret, "publicClient": False,
                           "protocol": "openid-connect", "standardFlowEnabled": True,
                           "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
                           "redirectUris": [origin + "/organization/callback/"],
                           "attributes": {"pkce.code.challenge.method": "S256"}}]}
    path = directory / "pilot-realm.json"
    path.write_text(json.dumps(config))
    path.chmod(0o444)
    return subject, password, secret


def client(trust):
    session = requests.Session()
    session.trust_env = False
    session.verify = str(trust)
    return session


def login(origin, issuer, trust, account, password):
    """Walk the real issuer's HTML form and callback with a cookie jar."""
    s = client(trust)
    start = s.get(origin + "/organization/login/", allow_redirects=False, timeout=8)
    auth = start.headers["Location"]
    assert auth.startswith(issuer + "/protocol/openid-connect/auth?")
    query = parse_qs(urlsplit(auth).query)
    assert query["code_challenge_method"] == ["S256"] and query["state"] and query["nonce"]
    form = Form()
    form.feed(s.get(auth, timeout=8).text)
    assert form.action and form.action.startswith(issuer + "/")
    submit = s.post(form.action, data={"username": account, "password": password},
                    allow_redirects=False, timeout=10)
    callback = submit.headers["Location"]
    assert callback.startswith(origin + "/organization/callback/?")
    assert "code" in parse_qs(urlsplit(callback).query)
    result = s.get(callback, allow_redirects=False, timeout=8)
    return s, result.status_code, callback
