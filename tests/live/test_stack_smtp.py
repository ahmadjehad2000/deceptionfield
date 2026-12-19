"""Postfix (a real MTA) as a submission server: the `email` destination through STARTTLS and AUTH, and the
message as Postfix delivered it to a mailbox, parsed again."""
import json
import subprocess
import time
import uuid
from email import message_from_bytes, policy
from email.utils import parsedate_to_datetime

import pytest

from conftest import LOCAL, destination, ingest, need, rows

pytestmark = pytest.mark.django_db
SEPARATOR = b"\n=====dfv-next-message=====\n"


def mailbox(needle: str, wait: float = 20):
    """The delivered message whose subject holds `needle`, as Postfix wrote it to soc's Maildir."""
    script = "for f in /home/soc/Maildir/new/*; do [ -f \"$f\" ] && cat \"$f\" && printf '%s' \"$SEP\"; done; true"
    deadline = time.monotonic() + wait
    while True:
        raw = subprocess.run(["docker", "exec", "-e", f"SEP={SEPARATOR.decode()}", "dfv-postfix", "sh", "-c", script],
                             capture_output=True, check=True).stdout
        for data in filter(None, raw.split(SEPARATOR)):
            mail = message_from_bytes(data, policy=policy.default)
            if needle in str(mail["Subject"]):
                return mail
        if time.monotonic() > deadline:
            return None
        time.sleep(1)


def profile(stack, secret, password=None, ca="ca"):
    need("dfv-postfix")
    return {"type": "email", "host": "127.0.0.1", "port": stack["ports"]["smtp"], "user": "notifier@dfv.test",
            "password_file": secret(f"smtp-{uuid.uuid4().hex}.pass", password or stack["smtp"]["password"]),
            "sender": "alerts@dfv.test", "ca_file": stack[ca], **LOCAL}


def test_a_notice_is_submitted_with_starttls_and_auth_and_delivered_whole(stack, hq, secret):
    from deceptionfield import export

    destination("mail", profile(stack, secret), to=["soc@dfv.test"])
    incident = ingest(hq, peer="198.51.100.41")
    export.work()
    assert rows("mail") == [("acknowledged", "")]
    mail = mailbox(str(incident.uid))
    assert mail is not None
    assert str(mail["Subject"]) == f"[DF-INC-{incident.uid}] high opened"
    assert (str(mail["From"]), str(mail["To"])) == ("alerts@dfv.test", "soc@dfv.test")
    assert parsedate_to_datetime(str(mail["Date"])).tzinfo is not None
    assert str(mail["Message-ID"]).endswith("@dfv.test>")
    received = " ".join(str(mail["Received"]).split())
    assert "with ESMTPSA" in received  # RFC 3848: ESMTP, S for STARTTLS, A for AUTH, as Postfix saw the session.
    assert mail.get_content_type() == "text/plain" and not mail.is_multipart()
    text = mail.get_content()
    assert text.startswith("HIGH · Restricted reference retrieved (opened)")  # The middle dot survived.
    notice = json.loads(text.split("Notice:\n", 1)[1])
    assert notice["incident"]["uid"] == str(incident.uid) and notice["ocsf"]["class_uid"] == 2004


def test_names_in_other_scripts_and_long_lines_survive_the_mta(stack, db, secret):
    from deceptionfield import channels, destconfig

    uid = str(uuid.uuid4())
    body = channels.probe_body(uid, "opened")
    body["incident"].update(source_kind="host", source="büro-pc", source_user="CORP\\Zoë Šílená 設定",
                            client="société-générale", site="münchen")
    body["ocsf"]["finding_info"]["title"] = "Très long " * 150  # One line of 1,500 characters: over SMTP's 998.
    config = destconfig.merge(profile(stack, secret), {"to": ["soc@dfv.test"]})
    assert channels._deliver(config, [body]) == [("acknowledged", "")]
    mail = mailbox(uid)
    assert mail is not None and mail.get_content_charset() == "utf-8"
    text = mail.get_content()
    assert "Source: CORP\\Zoë Šílená 設定 on büro-pc" in text and "Client: société-générale" in text
    assert "Très long " * 150 in text.replace("\n", "")  # Unbroken once decoded.
    assert json.loads(text.split("Notice:\n", 1)[1])["incident"]["source_user"] == "CORP\\Zoë Šílená 設定"


def test_a_wrong_password_and_an_untrusted_certificate_are_each_a_clear_failure(stack, hq, secret):
    from deceptionfield import export

    destination("wrong-pass", profile(stack, secret, password="not-the-password"), to=["soc@dfv.test"])
    destination("wrong-ca", profile(stack, secret, ca="other_ca"), to=["soc@dfv.test"])
    incident = ingest(hq, peer="198.51.100.42")
    export.work()
    assert rows("wrong-pass") == [("rejected", "SMTP authentication failed")]
    assert rows("wrong-ca") == [("delayed", "Destination certificate not trusted")]
    assert mailbox(str(incident.uid), wait=3) is None
