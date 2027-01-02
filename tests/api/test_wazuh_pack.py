"""The Wazuh rules (integrations/wazuh/) against records this manager really makes: one alert worth an email per
incident, one more when it gets worse, and a clear line for each. Matched here as Wazuh does; with
DF_WAZUH_CONTAINER=<a running wazuh-manager container> also by Wazuh's own wazuh-logtest."""
import json
import os
import re
import subprocess
from pathlib import Path
from xml.etree import ElementTree

import pytest
from django.utils import timezone

from deceptionfield import breadcrumbs, canaries, capture, config, export, healthlog, onboarding
from deceptionfield.models import Delivery, HealthEvent, Observation
from tests.api.factories import SYSTEM
from tests.api.test_breadcrumbs import agent, sign_in
from tests.api.test_record_context import opened, recorded

pytestmark = pytest.mark.django_db
PACK = Path(__file__).resolve().parents[2] / "integrations" / "wazuh"
EMAIL = 12  # Wazuh's default email_alert_level.


def flat(value, prefix=""):
    """A record as Wazuh's JSON decoder names its fields."""
    out = {}
    for key, inner in value.items():
        if isinstance(inner, dict):
            out |= flat(inner, f"{prefix}{key}.")
        elif inner is not None:
            out[prefix + key] = str(inner).lower() if isinstance(inner, bool) else str(inner)
    return out


def rules():
    found = {}
    for node in ElementTree.parse(PACK / "deceptionfield_rules.xml").getroot().iter("rule"):
        found[node.get("id")] = {
            "level": int(node.get("level")), "text": node.findtext("description"),
            "parents": (node.findtext("if_sid") or "").split(",") if node.findtext("if_sid") else [],
            "fields": [(f.get("name"), f.text.replace("\\.", ".")) for f in node.findall("field")],
            "decoded": node.findtext("decoded_as"), "program": node.findtext("program_name")}
    return found


def read_by(rule, program):
    """Whether Wazuh would offer this line to the rule: its JSON decoder takes a line only when it has no program name;
    a line of a system log has one, and only a rule for that program sees it (deceptionfield_decoders.xml)."""
    if rule["decoded"] == "json":
        return program is None
    return rule["program"] is None or bool(program and re.search(rule["program"], program))


def match(record, program=None):
    """(rule id, level, description) as Wazuh picks it: down the tree, the highest level first. `program` is the
    program name of a line that came out of a system log."""
    fields, table, current, best = flat(record), rules(), None, None
    while True:
        children = [(number, rule) for number, rule in table.items()
                    if (current in rule["parents"] if current else not rule["parents"])
                    and read_by(rule, program) and all(name in fields and re.search(form, fields[name]) for name, form in rule["fields"])]
        if not children:
            return best
        current, rule = max(children, key=lambda item: item[1]["level"])
        best = (current, rule["level"], re.sub(r"\$\(([^)]+)\)", lambda m: fields.get(m[1], ""), rule["text"]))


@pytest.fixture
def story(tenants, monkeypatch):
    """(what happened, its record) for one of each kind of line the archive holds."""
    monkeypatch.setitem(config.settings.CONFIG, "destinations", {"archive": {"type": "ndjson", "path": "/x"}})
    config.save("test", "health.heartbeat_minutes", 5)
    file_opened = opened(tenants, {"user": "j.doe", "process": "/usr/bin/less", "pid": 4711})
    item = breadcrumbs.item("filezilla", "10.20.0.5")
    onboarding.add_item(SYSTEM, "a", item)
    secret = breadcrumbs.password("a", item["id"], "ws-17")
    stolen = capture.credential("ftp", "svc-ftp-backup", secret, research=True)
    guess = capture.credential("ftp", "root", "Summer2026!", research=True)
    canaries.create(SYSTEM, "a", "a1", "gcp_key", "Export account", match="svc-x@acme-prod.iam.gserviceaccount.com")
    token = canaries.CanaryToken.objects.get(kind="gcp_key")
    first, second, third, fourth = (sign_in(c, name=f"decoy-{n}") for n, c in enumerate((guess, guess, stolen, stolen)))
    used = canaries.record(token.ident, "gcp_key", "198.51.100.7", {"method": "storage.buckets.list"}, event_id="e1")
    row = HealthEvent.objects.create(client_id="a", site="a1", kind="listener", subject="ws-17/smb", state="failed",
                                     previous="ok", text="Decoy smb on ws-17 is not serving")
    back = HealthEvent.objects.create(client_id="a", site="a1", kind="listener", subject="ws-17/smb", state="ok",
                                      previous="failed", text="Decoy smb on ws-17 is serving")
    healthlog.heartbeat(timezone.now())
    beat = Delivery.objects.get(kind="health", event="heartbeat").snapshot
    return {"file": recorded(file_opened), "sign-in": recorded(first), "again": recorded(second),
            "stolen": recorded(third), "stolen again": recorded(fourth), "bait key": recorded(used.observation),
            "decoy died": healthlog.record_body(row), "decoy back": healthlog.record_body(back), "heartbeat": beat}


EXPECTED = {"file": ("110813", "j.doe touched the decoy file payroll.txt on ws-17 with /usr/bin/less"),
            "sign-in": ("110804", "Sign-in tried on a decoy on decoy-0, from "),
            "again": ("110801", "again, Sign-in tried on a decoy"),
            "stolen": ("110810", "a password stolen from ws-17 was used on decoy-2, from "),
            "stolen again": ("110801", "again, Planted credential used on a decoy (stolen from ws-17)"),
            "bait key": ("110811", 'the bait account "Export account" was used, from 198.51.100.7'),
            "decoy died": ("110852", "Decoy smb on ws-17 is not serving"),
            "decoy back": ("110850", "Decoy smb on ws-17 is serving"), "heartbeat": ("110860", "The manager is running")}


def test_each_record_gets_the_rule_and_the_line_it_should(story):
    for name, (number, says) in EXPECTED.items():
        found = match(story[name])
        assert found and found[0] == number and says in found[2], (name, found)
    emailed = [name for name in story if match(story[name])[1] >= EMAIL]
    assert emailed == ["file", "sign-in", "stolen", "bait key", "decoy died"]


def test_an_observation_that_raised_nothing_matches_no_rule(tenants):
    agent("ws-17")
    obs = sign_in(capture.credential("ftp", "root", "x", research=True))
    obs.finding.delete()
    assert match(export.record(Delivery(kind="record", evidence=Observation.objects.get(pk=obs.pk)))) is None


def test_wazuh_itself_agrees(story):
    container = os.environ.get("DF_WAZUH_CONTAINER")
    if not container:
        pytest.skip("DF_WAZUH_CONTAINER names no running Wazuh manager")
    subprocess.run(["docker", "cp", str(PACK / "deceptionfield_rules.xml"),
                    f"{container}:/var/ossec/etc/rules/deceptionfield_rules.xml"], check=True, capture_output=True)
    shown = [(story[name], number, says) for name, (number, says) in EXPECTED.items()]
    shown += [(behind(story[name]), number, "AI agent") for name, number in AGENT.items()]
    lines = "".join(json.dumps(record) + "\n" for record, _, _ in shown)
    out = subprocess.run(["docker", "exec", "-i", container, "sh", "-c",
                          "chown root:wazuh /var/ossec/etc/rules/deceptionfield_rules.xml; "
                          "/var/ossec/bin/wazuh-logtest 2>&1"], input=lines, text=True, capture_output=True,
                         timeout=60).stdout
    got = re.findall(r"\n\tid: '(\d+)'\s+level: '(\d+)'\s+description: '(.*)'", out)
    assert [number for number, _, _ in got] == [number for _, number, _ in shown], out[-3000:]
    for (_, level, text), (record, _, says) in zip(got, shown, strict=True):
        assert says in text and int(level) == match(record)[1], text
    # A machine's own lines as a Wazuh agent forwards them from the system log, header and all.
    subprocess.run(["docker", "cp", str(PACK / "deceptionfield_decoders.xml"),
                    f"{container}:/var/ossec/etc/decoders/deceptionfield_decoders.xml"], check=True, capture_output=True)
    base = {"schema": "deceptionfield.hit/1", "run": "4aac9c5b", "n": 2, "at": "2027-01-01T11:12:59Z"}
    own = {"110821": {**base, "kind": "hit", "decoy": "ssh", "peer": "10.1.2.3", "action": "login"},
           "110822": {**base, "kind": "hit", "decoy": "endpoint", "peer": "127.0.0.1", "action": "read", "file": "/srv/share/pay.txt",
                      "actor": {"user": "j.doe", "process": "cat", "pid": 7}},
           "110823": {**base, "kind": "plan", "removed": ["ssh"], "left": 3}, "110824": {**base, "kind": "start"}}
    lines = "".join(f"Jan  1 11:12:59 web-01 {MACHINE}[812]: {json.dumps(line)}\n" for line in own.values())
    out = subprocess.run(["docker", "exec", "-i", container, "sh", "-c",
                          "chown root:wazuh /var/ossec/etc/decoders/deceptionfield_decoders.xml; /var/ossec/bin/wazuh-logtest 2>&1"],
                         input=lines, text=True, capture_output=True, timeout=60).stdout
    assert re.findall(r"\n\tid: '(\d+)'", out) == list(own), out[-3000:]


MACHINE = "deceptionfield-agent"


@pytest.mark.parametrize("program", [None, MACHINE])
def test_what_a_machine_writes_itself_has_rules_of_its_own(program):
    """0.2.7: lines as agent/internal/hitlog writes them. Quiet, as the manager sends the same hit as an incident;
    only a manager that takes decoys away is worth an email. From a system log (`program`), they match only through
    the decoder of their own: until 0.2.8-hf no rule ever did."""
    line = {"schema": "deceptionfield.hit/1", "run": "4aac9c5b", "n": 2, "at": "2027-01-01T11:12:59Z"}
    hit = {**line, "kind": "hit", "decoy": "ssh", "protocol": "ssh", "port": 22, "peer": "10.1.2.3", "action": "login", "outcome": "refused", "user": "root"}
    file = {**line, "kind": "hit", "decoy": "endpoint", "protocol": "file", "peer": "127.0.0.1", "action": "read", "outcome": "opened",
            "file": "/srv/share/pay.txt", "actor": {"user": "j.doe", "process": "cat", "pid": 7}}
    assert match(hit, program) == ("110821", 5, "Deception Field, from the machine itself: login on the decoy ssh, from 10.1.2.3")
    assert match(file, program) == ("110822", 7, "Deception Field, from the machine itself: j.doe touched the decoy file /srv/share/pay.txt with cat")
    number, level, _ = match({**line, "kind": "plan", "removed": ["ssh"], "left": 3}, program)
    assert number == "110823" and level >= EMAIL
    assert match({**line, "kind": "start"}, program)[0] == ("110820" if program is None else "110824")


def behind(record, first=True):
    """The record as it is when an AI agent is very likely behind its incident (export._behind)."""
    extra = {"behind": "very-likely", **({"behind_first": True} if first else {})}
    return {**record, "finding": {**record["finding"], **extra}}


# Whatever rule a line had, the one that showed an AI agent says so, and is never quieter for it.
AGENT = {"file": "110806", "sign-in": "110806", "again": "110806", "stolen": "110807", "stolen again": "110806",
         "bait key": "110807"}


def test_the_line_that_shows_an_ai_agent_says_so_whatever_else_it_is(story):
    for name, number in AGENT.items():
        before, after = match(story[name]), match(behind(story[name]))
        assert after[0] == number and "AI agent" in after[2] and after[1] >= max(before[1], EMAIL), (name, before, after)
        assert match(behind(story[name], first=False)) == before, name  # Said once for an incident.
