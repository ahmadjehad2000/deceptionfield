"""A finding's evidence over the API: scoped like the finding, typed per kind of finding, and without a token's
label or identifier for a viewer."""
import json
import uuid

import pytest
from django.db import transaction
from django.test import Client as HttpClient

from deceptionfield import canaries, evidence, services
from deceptionfield.models import Finding, Observation, Revision, Sensor

from factories import BASE, SYSTEM

pytestmark = pytest.mark.django_db
API = "/api/v1"
LABEL = "Finance wiki: payroll page"
BLOCKS = ("decoy", "actor", "token", "request", "connection", "credential", "lookup", "log", "agent")
MANIFEST = {
    "listeners": [{"id": "web", "protocol": "http", "port": 8080}, {"id": "files", "protocol": "file"}],
    "placements": [
        {"id": "payroll", "listener": "web", "asset": "a", "title": "Payroll export", "audience": "restricted",
         "owner": "Finance", "path": "/payroll"},
        {"id": "passwords", "listener": "files", "asset": "a", "title": "Passwords", "audience": "restricted",
         "owner": "IT", "file_name": "passwords.xlsx", "file_location": "documents"}],
}


def get(user, path):
    http = HttpClient()
    http.force_login(user)
    return http.get(path)


def evidence_of(user, finding):
    response = get(user, f"{API}/findings/{finding.pk}/evidence")
    assert response.status_code == 200, response.content
    return response.json()


def filled(body):
    return {name for name in BLOCKS if body[name] is not None}


def hit(kind, detail, label=LABEL, **record):
    """A token of `kind` on site a1, one recorded hit of it, and the finding that hit raised."""
    create = {"aws_key": {"match": "AKIAIOSFODNN7EXAMPLE", "secret": "bait-secret"},
              "ad_user": {"match": "CORP\\svc_sql"}, "ai_doc": {"form": "runbook"}}.get(kind, {})
    token = canaries.create(SYSTEM, "a", "a1", kind, label, **create)
    recorded = canaries.record(token.ident, kind, "203.0.113.9", detail, **record)
    return token, Finding.objects.get(evidence=recorded.observation)


def agent_finding(site, name, rule, **observation):
    sensor = Sensor.objects.create(site_id=site, name=name, credential=name.ljust(64, "x"))
    revision = Revision.objects.create(sensor=sensor, digest="e" * 64, manifest=MANIFEST, actor="t")
    obs = Observation.objects.create(event_id=uuid.uuid4(), sensor=sensor, revision=revision, observed=BASE,
                                     audience="restricted", **observation)
    finding = Finding(evidence=obs, title="t", reason="r", rule=rule, severity="high")
    with transaction.atomic():
        return services.record_findings(sensor.site, [finding])[0]


def test_another_clients_finding_is_not_found(tenants):
    theirs, ours = tenants.findings["b1"], tenants.findings["a1"]
    for name in ("viewer_a", "admin_a", "site_a1"):
        assert get(tenants.users[name], f"{API}/findings/{theirs.pk}/evidence").status_code == 404
        assert evidence_of(tenants.users[name], ours)["finding"] == ours.pk
    assert get(tenants.users["site_a1"], f"{API}/findings/{tenants.findings['a2'].pk}/evidence").status_code == 404
    assert HttpClient().get(f"{API}/findings/{ours.pk}/evidence").status_code == 401


def test_a_viewer_reads_the_evidence_without_the_tokens_label_or_identifier(tenants):
    arn = "arn:aws:iam::111122223333:user/svc-backup-legacy"
    token, finding = hit("aws_key", {"event": "GetCallerIdentity", "service": "sts.amazonaws.com",
                                     "principal_type": "IAMUser", "principal": arn, "account": "111122223333",
                                     "principal_id": "AIDAEXAMPLEID"}, event_id="e-1")
    viewer, admin, analyst = (tenants.users[name] for name in ("viewer_a", "admin_a", "analyst"))
    seen = evidence_of(viewer, finding)
    assert seen["token"] == {"kind": "aws_key", "label": None, "identifier": None, "repeats": 0, "preview": None}
    assert LABEL not in json.dumps(seen) and token.match not in json.dumps(seen)
    # Who the caller was names the honey principal: a viewer gets the kind of identity and no more.
    assert seen["log"]["principal_type"] == "IAMUser" and "111122223333" not in json.dumps(seen)
    for user in (admin, analyst):
        assert evidence_of(user, finding)["token"] == {**seen["token"], "label": LABEL, "identifier": token.match}
    full = evidence_of(admin, finding)
    assert (full["log"]["principal"], full["log"]["account"], full["log"]["principal_id"]) == (
        arn, "111122223333", "AIDAEXAMPLEID")
    # Everything else is the same for both, and no reader is ever sent the bait secret.
    assert {**full, "token": None, "log": None} == {**seen, "token": None, "log": None}
    assert "bait-secret" not in json.dumps(evidence_of(admin, finding))
    # The incident's timeline and the handoff packet keep the same rule.
    row = get(viewer, f"{API}/incidents/{finding.incident_id}").json()["timeline"][0]
    assert row["token"] == seen["token"] and row["evidence"] == f"/api/v1/findings/{finding.pk}/evidence"
    assert get(admin, f"{API}/incidents/{finding.incident_id}").json()["timeline"][0]["token"]["label"] == LABEL
    packet = get(viewer, f"/findings/{finding.pk}/packet/")
    assert packet["Content-Disposition"] == (
        f'attachment; filename="INC-{finding.incident_id}-finding-{finding.pk}-handoff.json"')
    assert packet.json()["canary"]["label"] is None and LABEL not in packet.content.decode()
    assert "111122223333" not in packet.content.decode()
    assert "111122223333" not in get(viewer, f"{API}/operations/observations/{finding.evidence_id}").content.decode()
    assert get(admin, f"/findings/{finding.pk}/packet/").json()["canary"]["detail"]["principal"] == arn
    assert get(admin, f"/findings/{finding.pk}/packet/").json()["canary"]["label"] == LABEL
    assert LABEL not in get(viewer, f"{API}/operations/observations/{finding.evidence_id}").content.decode()
    assert LABEL in get(admin, f"{API}/operations/observations/{finding.evidence_id}").content.decode()


def test_a_network_decoy_and_a_decoy_file_name_the_decoy_and_who_touched_it(tenants):
    boss = tenants.users["boss"]
    network = evidence_of(boss, agent_finding("a1", "net", "restricted-retrieval", listener="web", peer="10.0.0.7",
                                              placement="payroll", action="GET", outcome="served",
                                              peer_topology="direct"))
    assert network["family"] == "network" and filled(network) == {"decoy"}
    assert network["decoy"] == {
        "listener": "web", "protocol": "http", "port": 8080, "placement": "payroll", "title": "Payroll export",
        "owner": "Finance", "audience": "restricted", "path": "/payroll", "file_name": None, "file_location": None,
        "exception": None, "session": None}
    assert (network["sensor"], network["site"], network["action"], network["outcome"]) == ("net", "a1", "GET", "served")
    assert (network["source"], network["source_topology"]) == ("10.0.0.7", "direct")
    assert network["attack"] == ["T1083", "T1213"] and network["attribution"].startswith("Actor unknown")
    assert network["observed"] == BASE.isoformat().replace("+00:00", "Z")
    endpoint = evidence_of(boss, agent_finding("a1", "host", "restricted-file-opened", listener="files",
                                               peer="10.0.0.8", placement="passwords", action="read",
                                               outcome="opened", actor={"user": "CORP\\kim", "process": "x" * 600,
                                                                        "pid": 4242}))
    assert endpoint["family"] == "endpoint" and filled(endpoint) == {"decoy", "actor"}
    assert endpoint["actor"] == {"user": "CORP\\kim", "process": "x" * evidence.TEXT_MAX, "pid": 4242}
    assert (endpoint["decoy"]["protocol"], endpoint["decoy"]["port"]) == ("file", None)
    assert (endpoint["decoy"]["file_name"], endpoint["decoy"]["file_location"]) == ("passwords.xlsx", "documents")
    # A revision that no longer describes the listener leaves the protocol empty; nothing fails.
    bare = evidence_of(boss, tenants.findings["a1"])
    assert bare["family"] == "network" and (bare["decoy"]["protocol"], bare["decoy"]["title"]) == ("", None)


def test_a_url_token_and_a_dns_token_show_the_request_and_the_lookup(tenants, settings):
    boss = tenants.users["boss"]
    detail = {"method": "GET", "path": "/report.pdf", "query_names": ["key"], "user_agent": "curl/8.5", "referer": "",
              "headers": {"X-Forwarded-For": "198.51.100.4", "Via": ""}}
    token, finding = hit("url", detail, preview="Slack")
    body = evidence_of(boss, finding)
    assert body["family"] == "token" and filled(body) == {"token", "request"} and body["sensor"] is None
    assert body["token"] == {"kind": "url", "label": LABEL, "identifier": None, "repeats": 0, "preview": "Slack"}
    assert body["request"] == {"method": "GET", "path": "/report.pdf", "query_names": ["key"],
                               "user_agent": "curl/8.5", "referer": None,
                               "headers": [{"name": "X-Forwarded-For", "value": "198.51.100.4"}],
                               "authorization": None, "body": None, "local": None, "generated": False}
    assert body["source"] == "203.0.113.9" and "Slack" in body["attribution"]
    assert body["attack"] == ["T1552", "T1213"]
    settings.CANARY_DNS_ZONE = "canary.test"
    _, lookup = hit("dns", {"qname": f"x.{token.ident}.canary.test", "qtype": "A", "labels": ["x"]}, label="Config")
    body = evidence_of(boss, lookup)
    assert body["family"] == "token" and filled(body) == {"token", "lookup"}
    assert body["lookup"] == {"name": f"x.{token.ident}.canary.test", "type": "A", "labels": ["x"]}


def test_a_cloud_and_an_identity_tripwire_show_the_log_event(tenants):
    boss = tenants.users["boss"]
    _, cloud = hit("aws_key", {"event": "GetCallerIdentity", "service": "sts.amazonaws.com", "region": "us-east-1",
                               "user_agent": "aws-cli/2.15", "error": "", "event_id": "e-1"}, event_id="e-1")
    body = evidence_of(boss, cloud)
    assert body["family"] == "cloud" and filled(body) == {"token", "log"}
    assert body["log"] == {
        "provider": "aws", "event": "GetCallerIdentity", "service": "sts.amazonaws.com", "region": "us-east-1",
        "user": None, "application": None, "client_application": None, "service_principal": None, "resource": None,
        "user_agent": "aws-cli/2.15", "error": None, "event_id": "e-1", "reported_by": None,
        "principal_type": None, "principal": None, "principal_id": None, "account": None, "issuer": None,
        "location": None, "os": None, "browser": None}
    assert body["token"]["identifier"] == "AKIAIOSFODNN7EXAMPLE" and body["source_topology"] == "cloud-log"
    _, identity = hit("ad_user", {"event": 4769, "user": "svc_sql", "event_id": "r-9", "reported_by": "10.1.1.5"},
                      label="Kerberoast lure", event_id="r-9", outcome="ticket-requested")
    body = evidence_of(boss, identity)
    assert body["family"] == "identity" and body["rule"] == "kerberoast-lure"
    assert (body["log"]["provider"], body["log"]["event"], body["log"]["user"], body["log"]["reported_by"]) == (
        "ad", "4769", "svc_sql", "10.1.1.5")
    # A log that names no caller address has no source.
    token = canaries.create(SYSTEM, "a", "a1", "entra_user", "Honey user", match="svc.backup@example.com")
    unknown = canaries.record(token.ident, "entra_user", "0.0.0.0", {"app": "Azure Portal"}, event_id="s-1")
    body = evidence_of(boss, Finding.objects.get(evidence=unknown.observation))
    assert body["source"] is None and (body["log"]["provider"], body["log"]["application"]) == ("entra", "Azure Portal")


def test_an_ai_agent_tripwire_shows_the_tool_call_and_the_key_state_within_bounds(tenants):
    boss = tenants.users["boss"]
    arguments = {f"arg{n:02}": "v" * 80 for n in range(40)}
    _, call = hit("mcp_server", {"request": "tools/call", "tool": "export_customers", "arguments": arguments,
                                 "argument_count": 40, "client": "agent-kit 1.2", "user_agent": "python-httpx/0.27",
                                 "headers": {}}, outcome="tool-called")
    body = evidence_of(boss, call)
    assert body["family"] == "ai" and filled(body) == {"token", "request", "agent"}
    assert body["rule"] == "ai-decoy-tool-called" and body["references"] == ["AML.T0053", "AML.T0085.001"]
    agent = body["agent"]
    assert (agent["request"], agent["tool"], agent["client"], agent["argument_count"]) == (
        "tools/call", "export_customers", "agent-kit 1.2", 40)
    assert len(agent["arguments"]) == evidence.ITEMS_MAX and agent["arguments"][0] == {"name": "arg00", "value": "v" * 80}
    assert body["request"]["user_agent"] == "python-httpx/0.27" and agent["key"] is None
    _, key = hit("llm_key", {"method": "POST", "path": "/v1/messages", "key": "matched", "user_agent": "sdk/1"},
                 label="Env file", outcome="llm-key-used")
    body = evidence_of(boss, key)
    assert (body["agent"]["key"], body["agent"]["api_family"]) == ("matched", "messages")
    assert (body["request"]["method"], body["request"]["path"]) == ("POST", "/v1/messages")
    _, doc = hit("ai_doc", {"method": "GET", "path": "", "form": "runbook", "reader": "agent"}, label="Runbook",
                 outcome="canary-followed")
    body = evidence_of(boss, doc)
    assert (body["agent"]["form"], body["agent"]["reader"], body["agent"]["api_family"]) == ("runbook", "agent", None)
