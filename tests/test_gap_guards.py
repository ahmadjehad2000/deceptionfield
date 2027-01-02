"""One guard per gap closed in 0.2.4rc1, so none of them can come back unnoticed."""
import pytest
from django.test import Client as HttpClient
from django.urls import URLPattern, URLResolver, get_resolver

pytestmark = pytest.mark.django_db

# The only server-rendered pages: sign-in and its second factor, SSO, the console shell, public token endpoints, the
# agent download and the handoff packet (JSON). Everything else a person uses is the console at /app/.
HTML_VIEWS = {
    "deceptionfield.console.SignIn", "deceptionfield.signin.verify", "deceptionfield.signin.enrol",
    "deceptionfield.signin.passkey", "django.contrib.auth.views.LogoutView", "deceptionfield.organization.start",
    "deceptionfield.organization.callback", "deceptionfield.agentdownload.download", "deceptionfield.mcp.endpoint",
    "deceptionfield.console.shell", "deceptionfield.views.packet", "deceptionfield.wire.wire",
    *(f"deceptionfield.canaryhttp.{name}" for name in ("hit", "event", "web", "mcp", "llm", "document", "agent", "kube")),
}


def _views(patterns, prefix=""):
    for p in patterns:
        if isinstance(p, URLResolver):
            if str(p.pattern).startswith("api/v1/"):
                continue  # The API: JSON only, guarded by its own tests.
            yield from _views(p.url_patterns, prefix + str(p.pattern))
        elif isinstance(p, URLPattern):
            view = getattr(p.callback, "view_class", p.callback)
            yield prefix + str(p.pattern), f"{view.__module__}.{view.__qualname__}"


def test_no_legacy_html_pages():
    """The older Django pages moved into the console (Operations); a new server-rendered page fails here."""
    views = dict(_views(get_resolver().url_patterns))
    others = {route: name for route, name in views.items()
              if name not in HTML_VIEWS and not name.startswith("deceptionfield.urls.moved.")
              and not name.startswith("deceptionfield.api.")}
    assert not others, f"server-rendered views outside the console: {others}"


@pytest.mark.parametrize("old,new", [
    ("/", "/app/"), ("/overview/", "/app/ops"), ("/observations/?q=GET", "/app/ops/observations?q=GET"),
    ("/observations/12/", "/app/ops/observations/12"), ("/deployments/build/configure/", "/app/ops/deployments/build"),
    ("/deployments/build/commission/3/", "/app/ops/deployments/build/checks/3"), ("/fleet/", "/app/ops/fleet"),
    ("/sensors/build/status/", "/app/ops/fleet?q=build"), ("/sensors/build/runtime/", "/app/ops/sensors/build/runtime"),
    ("/fleet/build/archive/", "/app/ops/fleet/build/archive"), ("/findings/4/intelligence/", "/app/ops/findings/4/intelligence"),
    ("/destinations/", "/app/ops/destinations"), ("/placements/", "/app/ops/placements"),
])
def test_old_addresses_redirect_into_the_console(old, new):
    response = HttpClient().get(old)
    assert response.status_code == 301 and response["Location"] == new


def test_every_operations_route_has_a_console_page():
    """Each /operations/ read the API offers is shown somewhere in the console's ops pages."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    console = "".join(p.read_text("utf-8") for p in (root / "console" / "src" / "pages" / "ops").glob("*.tsx"))
    for path in ("/operations/overview", "/operations/findings", "/operations/observations", "/operations/placements",
                 "/operations/deployments", "/checks", "/runtime", "/operations/enrollment", "/operations/fleet",
                 "/replay", "/operations/destinations", "/intelligence"):
        assert path in console, path


def test_agents_update_themselves_and_health_has_a_memory():
    """Automatic agent updates, health history and notices, and report email stay wired end to end."""
    import inspect
    from pathlib import Path

    from deceptionfield import export, wire
    root = Path(__file__).resolve().parents[1]
    assert "update" in wire.Report.model_fields
    assert "agentupdate.offer(" in inspect.getsource(wire)
    minute = inspect.getsource(export.minute)
    assert "healthlog.tick, now)" in minute and "reports.mail, now)" in minute
    go_wire = (root / "agent" / "internal" / "wire" / "wire.go").read_text("utf-8")
    assert 'json:"agent_update,omitempty"' in go_wire and 'json:"update,omitempty"' in go_wire
    loop = (root / "agent" / "internal" / "agent" / "agent.go").read_text("utf-8")
    assert "updates.offered(" in loop and "updates.overdue()" in loop and "updates.synced()" in loop
    assert "VERSION" in (root / "Dockerfile").read_text("utf-8")
    console = root / "console" / "src"
    assert "HealthHistory" in (console / "pages" / "agent" / "AgentPage.tsx").read_text("utf-8")
    assert "AgentUpdates" in (console / "pages" / "client" / "AgentsSection.tsx").read_text("utf-8")
    assert "ReportEmail" in (console / "pages" / "client" / "Reports.tsx").read_text("utf-8")


def test_agent_surfaces_reach_every_os():
    """Decoy hosts on every OS and over IPv6, macOS open detection, profile breadcrumbs and SMB uploads."""
    import inspect
    from pathlib import Path

    from deceptionfield import breadcrumbs, contracts, uploads, wire
    root = Path(__file__).resolve().parents[1] / "agent" / "internal"
    for name in ("decoyhost_linux.go", "decoyhost6_linux.go", "decoyhost_windows.go", "decoyhost_darwin.go"):
        assert "hostedKinds[DecoyHostProtocol]" in (root / "listener" / name).read_text("utf-8") \
            or name == "decoyhost6_linux.go", name
    assert "decoyHostsV6 = " in (root / "listener" / "decoyhost_linux.go").read_text("utf-8")
    contracts.Listener.model_validate({"id": "h", "protocol": "decoy-host", "addresses": ["fd00:1::9"]})
    assert "DECOY_HOST_V6 in capabilities" in inspect.getsource(wire.for_capabilities)
    assert "NewWatcher" in (root / "filedecoy" / "watch_darwin.go").read_text("utf-8")
    assert '"darwin": "file-read-macos"' in (root / "agent" / "info.go").read_text("utf-8")
    assert {"rdp", "ssh-config", "history", "putty", "winscp"} <= set(breadcrumbs.KINDS)
    assert "crumbs.Capability" in (root / "agent" / "info.go").read_text("utf-8")
    assert '"uploads": True' in inspect.getsource(wire) and callable(uploads.receive)
    assert "takesUploads()" in (root / "listener" / "smb.go").read_text("utf-8")


def test_every_protocol_decoy_is_complete():
    """Each protocol of the contract has an agent listener, a fuzz target for its parser, a row in the docs, a name
    in the console, and a rule that its traffic raises."""
    import re
    from pathlib import Path

    from deceptionfield.contracts import SERVICE_PROTOCOLS
    from deceptionfield.policy import detail_rule
    root = Path(__file__).resolve().parents[1]
    listener = root / "agent" / "internal" / "listener"
    served = dict(re.findall(r'^\t"([a-z0-9-]+)":\s+\{(?:stream|packet): (serve\w+)\}', (listener / "proto.go").read_text("utf-8"),
                             re.M))
    fuzzed = "".join(p.read_text("utf-8") for p in listener.glob("*_test.go"))
    docs = (root / "docs" / "protocol-decoys.md").read_text("utf-8")
    console = (root / "console" / "src" / "pages" / "incident" / "Evidence.tsx").read_text("utf-8")
    for protocol in SERVICE_PROTOCOLS:
        assert protocol in served, f"{protocol}: no agent listener"
        assert re.search(rf"func Fuzz\w+\(f \*testing\.F\) \{{\s*(fuzzStream\(f, {served[protocol]}\b|[^}}]*{served[protocol]}\()",
                         fuzzed), f"{protocol}: no fuzz target"
        assert f"| `{protocol}` |" in docs, f"{protocol}: not in docs/protocol-decoys.md"
        assert re.search(rf'(^|[\s{{,])"?{re.escape(protocol)}"?: "', console, re.M), f"{protocol}: no console name"
        assert detail_rule(protocol, {"stream": {"bytes_in": 10}}), f"{protocol}: its traffic raises nothing"
    # SSH as well, which is no service protocol: Cowrie serves it for the Docker sensor (docs/protocol-decoys.md).
    assert set(served) == {*SERVICE_PROTOCOLS, "ssh"} and "func FuzzSSH(" in fuzzed and "| `ssh` |" in docs


def test_decoy_replies_stay_self_hosted_and_cover_every_surface(monkeypatch, settings):
    """Every reply surface is asked by the agent, prompted on the manager, in the contract and in the docs; a hosted
    provider is never used; onboarding and the client page set it."""
    import re
    import typing
    from pathlib import Path

    from deceptionfield import config, replies, wire
    root = Path(__file__).resolve().parents[1]
    agent = "".join(p.read_text("utf-8") for p in (root / "agent" / "internal" / "listener").glob("*.go")
                    if not p.name.endswith("_test.go"))
    asked = set(re.findall(r'(?:cv\.reply\(h\.e|rs\.ask\([^,]+\([^)]*\)\)), "([a-z0-9-]+)"', agent))
    docs = (root / "docs" / "llm-replies.md").read_text("utf-8")
    assert asked == set(replies.SURFACES) == set(replies.SYSTEM)
    assert set(typing.get_args(wire.ReplyRequest.model_fields["surface"].annotation)) == set(replies.SURFACES)
    for surface in replies.SURFACES:
        assert f"| `{surface}` |" in docs, f"{surface}: not in docs/llm-replies.md"
    monkeypatch.setitem(settings.CONFIG, "ai", {"cloud": {"type": "openai", "model": "m", "hosted": True}})
    with pytest.raises(ValueError, match="self-hosted"):
        config.save("ops", "replies.provider", "cloud")
    monkeypatch.setattr(config, "value", lambda key: "cloud" if key == "replies.provider" else None)
    assert replies.provider_name() is None
    console = root / "console" / "src" / "pages"
    assert "/llm-replies" in (console / "onboard" / "ProfileStep.tsx").read_text("utf-8")
    assert "LlmReplies" in (console / "ClientDetail.tsx").read_text("utf-8")


def test_decoys_resist_fingerprinting():
    """Personas reach every decoy, no decoy source holds a former fixed value or a known tell, the fingerprint suite
    runs, Cowrie gets its own identity, tarpits exist and decoy listeners stay plain TCP."""
    import json
    import re
    from pathlib import Path

    from deceptionfield import persona, wire
    from deceptionfield.contracts import SERVICE_PROTOCOLS, Listener
    root = Path(__file__).resolve().parents[1]
    listener = root / "agent" / "internal" / "listener"
    source = {p.name: p.read_text("utf-8") for p in listener.glob("*.go") if not p.name.endswith("_test.go")}
    tells = json.loads((root / "tests" / "fingerprint" / "tells.json").read_text("utf-8"))
    for tell in tells["former"] + [t for t in tells["honeypots"] if not t.get("case_insensitive")]:
        for name, text in source.items():
            assert tell["text"].rstrip("\r") not in text, f"{name} holds {tell['text']!r}: {tell['source']}"
    suite = (listener / "fingerprint_test.go").read_text("utf-8")
    assert "func TestNoDecoyGivesItselfAwayUnderAnyPersona" in suite
    listed = set(re.findall(r'"([a-z0-9-]+)":\s', suite.split("func fingerprintProbes", 1)[1].split("func probeOnce", 1)[0]))
    assert set(SERVICE_PROTOCOLS) <= listed, f"neither probed nor excused: {set(SERVICE_PROTOCOLS) - listed}"
    assert "lc.SetMultipathTCP(false)" in source["apart.go"]
    assert "persona" in __import__("inspect").getsource(wire.wire) and "persona" in wire.Report.model_fields
    summary = re.search(r"func \(p \*Persona\) Summary\(\)[^{]*\{(.*?)\n\}", source["persona.go"], re.S).group(1)
    assert set(re.findall(r'"([a-z_]+)":', summary)) == set(persona.SUMMARY_KEYS)
    compose = (root / "deploy" / "compose.yaml").read_text("utf-8")
    assert '${DF_HOME}/cowrie.env' in compose and (root / "deploy" / "cowrie-persona.sh").is_file()
    assert Listener(id="pit", protocol="tcp", port=2222, tarpit=True).tarpit
    assert "PersonaSection" in (root / "console" / "src" / "pages" / "ClientDetail.tsx").read_text("utf-8")


def test_intel_leaves_only_by_pull_and_sessions_replay():
    """Exports are pull-only and token-scoped, the Grafana dashboard reads only metrics the manager serves, Sentinel
    is a destination with its endpoints locked to the profile, a session's cast has the same bounds in Go and
    Python, and campaigns span clients for MSSP roles only."""
    import json
    import re
    from pathlib import Path

    from deceptionfield import campaigns, capture, channels, config, destconfig, feeds, notify
    from deceptionfield.api import auth
    root = Path(__file__).resolve().parents[1]
    source = (root / "deceptionfield" / "feeds.py").read_text("utf-8")
    assert not re.search(r"\b(httpx|requests|urllib\.request|smtplib|socket)\b", source), "feeds.py must not push"
    for path in ("/api/v1/feeds/blocklist/edge.txt", "/api/v1/feeds/misp/manifest.json", "/api/v1/feeds/suricata.rules",
                 "/api/v1/feeds/metrics"):
        assert auth.FEED_PATHS.match(path), path
    assert not auth.FEED_PATHS.match("/api/v1/feeds/settings/tokens")
    served = set(re.findall(r'"(deceptionfield_[a-z_]+)"', source))
    board = json.loads((root / "deploy" / "grafana" / "deceptionfield.json").read_text("utf-8"))
    used = {m for p in board["panels"] for t in p["targets"] for m in re.findall(r"deceptionfield_[a-z_]+", t["expr"])}
    assert used and used <= served, f"the dashboard reads metrics nobody serves: {used - served}"
    assert "sentinel" in channels._senders() and "sentinel" in notify.NOTICE_TYPES and "sentinel" in notify.RECORD_TYPES
    assert {"dce_url", "login_url", "dcr_id", "stream", "tenant_id"} <= destconfig.ENDPOINT_KEYS
    creds = (root / "agent" / "internal" / "listener" / "creds.go").read_text("utf-8")
    bounds = {name: int(n) for name, n in re.findall(r"\b(castFrames|castText|castTotal)\s*=\s*(\d+)", creds)}
    assert bounds == {"castFrames": capture.CAST_FRAMES, "castText": capture.CAST_TEXT, "castTotal": capture.CAST_TOTAL}
    assert "research.replay" in config.KEYS and all(k in config.KEYS for k in
                                                    ("campaigns.days", "campaigns.min_sources", "campaigns.max_sources"))
    api = (root / "deceptionfield" / "api" / "campaigns.py").read_text("utf-8")
    assert '("mssp_admin", "mssp_analyst")' in api and campaigns.KINDS == ("tool", "password")
    for doc in ("feeds.md", "session-replay.md", "campaigns.md"):
        assert (root / "docs" / doc).is_file(), doc
    assert feeds  # Imported: the module loads without a network client.


def test_trust_is_checked_by_machines_and_written_down():
    """CI scans for known vulnerabilities and risky patterns and fuzzes every decoy parser; a release refuses an
    image with a fixable critical vulnerability; Scorecard runs; the agent is built with a patched toolchain; the
    threat model, support, AGPL, HA and scale docs exist; the load test is in the tree."""
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    ci = (root / ".github" / "workflows" / "ci.yml").read_text("utf-8")
    for needle in ("govulncheck@", "-mode=binary", "gosec@", "pip-audit==", "npm audit --omit=dev", "aquasec/trivy:",
                   "-fuzztime"):
        assert needle in ci, needle
    fuzzed = set(re.findall(r"^func (Fuzz\w+)", (root / "agent/internal/listener/newdecoys_test.go").read_text("utf-8"),
                            re.M))
    assert len(fuzzed) >= 29 and "newdecoys_test.go" in ci
    release = (root / ".github" / "workflows" / "release.yml").read_text("utf-8")
    assert "--severity CRITICAL --ignore-unfixed" in release and (root / ".trivyignore").is_file()
    assert "scorecard" in (root / ".github" / "workflows" / "scorecard.yml").read_text("utf-8")
    gomod = (root / "agent" / "go.mod").read_text("utf-8")
    assert re.search(r"^toolchain go1\.\d+\.\d+$", gomod, re.M), "pin a patched Go toolchain"
    assert "GOTOOLCHAIN=auto" in (root / "Dockerfile").read_text("utf-8")
    for doc in ("docs/threat-model.md", "docs/agpl-for-mssps.md", "docs/high-availability.md", "docs/scale.md",
                "SUPPORT.md", "scripts/loadtest.py"):
        assert (root / doc).is_file(), doc
    assert "not a third-party audit" in (root / "docs" / "threat-model.md").read_text("utf-8")


# --- Closed in 0.2.4rc2 (the 0.2.4rc1 gap register's P0 and P1 rows, and the settings step-up) -----------------

def test_ops_090_a_trusted_proxy_s_forwarded_address_reaches_the_app(monkeypatch, settings):
    """The manager's waitress must pass X-Forwarded-For through; the app alone decides which peer to trust."""
    import inspect
    from deceptionfield import canaryhttp, cli, config
    assert "clear_untrusted_proxy_headers=False" in inspect.getsource(cli)  # Served for real: test_reachability.
    settings.BUILTIN_PROXIES = ["10.9.0.2"]
    assert "10.9.0.2" in config.trusted_proxies()
    from django.test import RequestFactory
    request = RequestFactory().get("/", REMOTE_ADDR="10.9.0.2", HTTP_X_FORWARDED_FOR="1.1.1.1, 192.0.2.4")
    assert canaryhttp.client_address(request) == "192.0.2.4"


def test_ops_069_the_console_cannot_name_a_host_file():
    from deceptionfield import config
    with pytest.raises(ValueError, match="manager.toml"):
        config.save_section("boss", "destination_profiles",
                            {"p": {"type": "slack", "url_file": "/etc/passwd"}}, None)


def test_ops_082_a_secret_a_saved_destination_names_is_never_deleted():
    from deceptionfield import config
    from deceptionfield.models import DestinationRevision, Setting
    config.save_section("boss", "destination_profiles", {"p": {"type": "slack", "url_file": {"secret": "https://a.example/1"}}}, None)
    ref = config.section("destination_profiles")["p"]["url_file"]
    DestinationRevision.objects.create(scope="org", name="d", profile="p", actor="boss", enabled=True,
                                       config={"type": "slack", "url_file": ref, "options": {}}, options={})
    config.save_section("boss", "destination_profiles", {"p": {"type": "slack", "url_file": {"secret": "https://a.example/2"}}}, None)
    kept = DestinationRevision.objects.get(name="d").config["url_file"]
    assert Setting.objects.filter(key="secret:" + kept.removeprefix(config.SECRET_REF)).exists()


def test_ui_186_a_long_client_identifier_still_gets_its_sites():
    from deceptionfield import enrollment, tenancy
    name = enrollment.site_name("c" * tenancy.SLUG_MAX, "headquarters", reserve=len("-net"))
    assert len(name) + len("-net") <= tenancy.SLUG_MAX


def test_wire_040_an_event_from_the_future_is_refused():
    from datetime import timedelta
    from types import SimpleNamespace
    from django.utils import timezone
    from deceptionfield import wire
    now = timezone.now()
    with pytest.raises(wire.OutsideClock):
        wire._in_clock([SimpleNamespace(observed=now + timedelta(days=365 * 73))], now)
    assert wire.CLOCK_AHEAD <= timedelta(minutes=10)


def test_ui_195_a_reload_keeps_what_is_on_screen():
    """useLoad keeps a page's data while it reloads: new recovery codes and "Saved" were wiped by a loading state."""
    from pathlib import Path
    hook = (Path(__file__).resolve().parents[1] / "console" / "src" / "useLoad.ts").read_text("utf-8")
    assert 'prev.value.state === "ready" ? prev' in hook


def test_ops_153_install_settings_change_only_after_a_recent_second_factor():
    from deceptionfield import mfa
    from deceptionfield.api import settings as settings_api
    import inspect
    for route in (settings_api.put_key, settings_api.delete_key, settings_api.put_section, settings_api.delete_section):
        assert "_change(request)" in inspect.getsource(route), route.__name__
    assert mfa.STEP_UP <= 900


def test_doc_002_decoy_replies_reach_the_model_from_compose():
    """The manager has no route out on Compose: replies go through the ai-worker over an internal network only the
    two share, and a stopped ai-worker is said, not silent."""
    from pathlib import Path

    import yaml

    from deceptionfield import replies
    compose = yaml.safe_load((Path(__file__).resolve().parents[1] / "deploy" / "compose.yaml").read_text("utf-8"))
    services = compose["services"]
    assert "DF_AI_RELAY" in services["manager"]["environment"] and "DF_AI_RELAY_LISTEN" in services["ai-worker"]["environment"]
    assert "ai" in services["manager"]["networks"] and {"ai", "egress"} <= set(services["ai-worker"]["networks"])
    assert compose["networks"]["ai"] == {"internal": True}
    assert "COMPOSE_PROFILES" in replies.RELAY_DOWN


def test_ver_001_fixed_addresses_are_outside_the_dynamic_range():
    """Caddy's fixed address on the public network was handed to the manager, which starts first: every install
    with DF_PUBLIC_HOST failed to start Caddy. A network with fixed addresses gives dynamic ones from a range that
    holds none of them."""
    import ipaddress
    from pathlib import Path

    import yaml
    compose = yaml.safe_load((Path(__file__).resolve().parents[1] / "deploy" / "compose.yaml").read_text("utf-8"))

    def resolve(text):
        return text.replace("${DF_PUBLIC_PREFIX:-172.31.250}", "172.31.250")
    fixed = {}
    for service in compose["services"].values():
        networks = service.get("networks") or {}
        for net, conf in (networks.items() if isinstance(networks, dict) else ()):
            if conf and conf.get("ipv4_address"):
                fixed.setdefault(net, []).append(ipaddress.ip_address(resolve(conf["ipv4_address"])))
    assert fixed, "no fixed addresses found"
    for net, addresses in fixed.items():
        ipam = compose["networks"][net]["ipam"]["config"][0]
        assert "ip_range" in ipam, f"{net}: fixed addresses but no ip_range for the dynamic ones"
        dynamic = ipaddress.ip_network(resolve(ipam["ip_range"]))
        assert all(address in ipaddress.ip_network(resolve(ipam["subnet"])) for address in addresses)
        assert not any(address in dynamic for address in addresses), (net, addresses, dynamic)


def test_ver_003_a_restore_on_a_new_host_brings_the_install_back_whole():
    """Restored on a new host as docs/backups.md says, the manager could not reach the database (the copied pg.pass
    was not the database's) and the bundled sensor's key was refused without a word."""
    from pathlib import Path

    import yaml
    root = Path(__file__).resolve().parents[1]
    script = (root / "deploy" / "backup.sh").read_text("utf-8")
    assert "ALTER ROLE" in script and "pg.pass" in script and "sensor.key" in script
    compose = yaml.safe_load((root / "deploy" / "compose.yaml").read_text("utf-8"))
    assert any(v.endswith("/sensor:/data/sensor:ro") for v in compose["services"]["backup"]["volumes"])
    assert "manager refused this sensor's key" in (root / "deceptionfield" / "sensor.py").read_text("utf-8")


def test_no_tracked_file_mixes_line_endings():
    """Edits appended LF lines to CRLF files three times in 0.2.4rc2; one ending per file keeps diffs and tools sane."""
    import subprocess
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    try:
        names = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True, check=True).stdout.split(b"\0")
    except (OSError, subprocess.CalledProcessError):
        import pytest
        pytest.skip("not a git checkout")
    mixed = []
    for name in filter(None, names):
        path = root / name.decode()
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\0" in data[:4096]:
            continue
        crlf = data.count(b"\r\n")
        if crlf and data.count(b"\n") != crlf or b"\r\r\n" in data:  # A doubled return is a blank line nobody wrote.
            mixed.append(name.decode())
    assert not mixed, mixed


# --- The MSSP ledger (0.2.4): each gap an operator reported from the field, by its number there -------------------

def _agent(name):
    from pathlib import Path
    return (Path(__file__).resolve().parents[1] / "agent" / "internal" / name).read_text("utf-8")


def test_mssp_001_udp_decoys_answer_from_the_address_asked():
    """On a host with several addresses the SIP decoy answered from another one, so it looked dead."""
    engine, udp = _agent("listener/engine.go"), _agent("listener/udp.go")
    assert "want.Where = true" in engine and "askWhere(fd)" in _agent("listener/apart.go") and "WriteMsgUDP(b, sourceControl(dst), peer)" in udp
    for system in ("linux", "darwin", "windows"):
        assert "func askWhere(" in _agent(f"listener/udp_{system}.go")


def test_mssp_003_the_mysql_decoy_offers_mysql_8s_sign_in():
    from deceptionfield import capture
    source = _agent("listener/mysql.go")
    assert "caching_sha2_password" in source and '"mysql-sha2"' in source and "mysql-sha2" in capture.CHALLENGE_SCHEMES


def test_mssp_004_the_hl7_decoy_has_no_fixed_name_or_clock():
    import json
    from pathlib import Path
    source = _agent("listener/meddecoys.go")
    assert "MAIN-HOSP" not in source and "20241201" not in source and 'now.Format("20060102150405")' in source
    # Skipped by the fingerprint suite before, as "no server identity": it is judged like the rest now.
    assert '"hl7":   "' not in _agent("listener/fingerprint_test.go")
    tells = json.loads((Path(__file__).parent / "fingerprint" / "tells.json").read_text("utf-8"))
    assert any(row["text"] == "|MAIN-HOSP|" for row in tells["former"])


def test_mssp_002_018_019_a_record_says_who_where_and_what():
    import inspect

    from deceptionfield import export, services
    source = inspect.getsource(export.record) + inspect.getsource(export._actor)
    assert all(f'"{key}"' in source for key in ("actor", "planted", "token", "finding"))
    assert "stolen from" in inspect.getsource(services.titled) and "token_of" in inspect.getsource(services.titled)


def test_mssp_005_a_dead_decoy_reaches_the_record_destinations():
    import inspect

    from deceptionfield import config, healthlog
    from deceptionfield.models import Delivery
    assert "enqueue(row)" in inspect.getsource(healthlog.tick) and config.KEYS["health.records"].default is True
    assert any(c.name == "delivery_health_unique" for c in Delivery._meta.constraints)


def test_mssp_007_a_password_can_be_changed_in_the_console_and_on_the_host():
    from pathlib import Path

    from deceptionfield import cli
    from deceptionfield.api import account
    root = Path(__file__).resolve().parents[1]
    assert account.change_password and "/me/password" in (root / "console/src/pages/account/Security.tsx").read_text("utf-8")
    assert "passwd" in cli._parser().format_help()


def test_mssp_008_the_agent_service_is_limited_and_only_root_can_replace_it():
    from deceptionfield import agentkit
    unit = _agent("linuxsvc/unit.go")
    for line in ("NoNewPrivileges=yes", "ProtectSystem=strict", "CapabilityBoundingSet=", "SystemCallFilter=", "guard --dir"):
        assert line in unit, line
    script = agentkit.install_commands(*agentkit._SAMPLE)["linux"]
    assert "service install" in script and "\numask 022\n" in script and "[Service]" not in script
    assert "rootOnly(o.Exe)" in _agent("linuxsvc/install_linux.go")


def test_mssp_009_015_021_no_key_file_a_private_authority_and_a_name_of_its_own():
    from deceptionfield import agentkit, cloud, netguard
    assert "identity" in cloud.GcpConnector.model_fields and "169.254.169.254" in str(netguard.METADATA)
    commands = agentkit.install_commands(*agentkit._SAMPLE)
    for os_name in ("linux", "macos"):
        assert "DF_AGENT_CA_FILE" in commands[os_name] and "DF_AGENT_NAME" in commands[os_name]
    assert "DF_AGENT_NAME" in commands["windows"]["script"] and "ca_file" in _agent("state/state.go")


def test_mssp_010_011_014_bait_is_aimed_and_an_agent_can_start_empty():
    from deceptionfield import contracts, enrollment, onboarding, wire
    assert {"sensors", "groups", "accounts"} <= set(onboarding.PlanItem.model_fields)
    assert enrollment.STARTS == ("plan", "nothing", "manifest")
    row = {"edit": "history", "accounts": {"only": ["a"], "skip": []}}
    assert contracts.PROFILE_ACCOUNTS == "profile-accounts" and "accounts" in contracts.Placement.model_fields
    assert row and "PROFILE_ACCOUNTS in capabilities" in __import__("inspect").getsource(wire)
    assert "goesTo(p)" in _agent("crumbs/crumbs.go")


def test_mssp_b16_every_token_that_places_a_file_takes_it_back():
    import inspect

    from deceptionfield import canaries, tripwires
    assert tripwires.key_file("gcp_key", {"key_json": "{}", "client_email": "a@b"}) == ("Google Cloud service account key", "a.json")
    assert 'if to == "disabled" and file_name(row):' in inspect.getsource(canaries)


def test_mssp_012_013_016_020_daily_operation():
    from datetime import timedelta
    from pathlib import Path

    from deceptionfield import cli, health
    from deceptionfield.api import operations
    assert health.HEALTHY_WINDOW == operations.FRESH == timedelta(seconds=90)
    script = (Path(__file__).resolve().parents[1] / "install.sh").read_text("utf-8")
    assert '--project-directory "$DF_HOME"' not in script and "compare_files" in script
    assert "sensors" in cli._parser().format_help()


def test_mssp_006_one_agent_can_be_several_servers():
    from deceptionfield import contracts, wire
    assert {"identities", "per_address"} <= set(contracts.Manifest.model_fields) and "listen_on" in contracts.Listener.model_fields
    assert "IDENTITIES not in capabilities" in __import__("inspect").getsource(wire.for_capabilities)
    engine = _agent("listener/engine.go")
    assert "e.whoAt(p.listener.ID, c.LocalAddr())" in engine and "e.whoAt(s.id, local)" in _agent("listener/udp.go")
    assert "KeepKeys(" in _agent("agent/agent.go")


def test_mssp_017_an_agents_ssh_opens_to_a_planted_password_and_to_nothing_else():
    """Since 0.2.8 one thing opens it: a password this install planted, where the client has trails (docs/trails.md).
    Behind it is a shell that runs nothing."""
    import inspect
    import re

    from deceptionfield import trails
    source, shell = _agent("listener/ssh.go"), _agent("listener/sshshell.go")
    assert source.count("sshAuthSuccess") == 1 and shell.count("sshAuthSuccess") == 1  # Sent once; named once.
    before = source[:source.index("sshAuthSuccess")]
    assert before.rstrip().endswith("if s.send([]byte{") and "if cv.research && h.planted(user, string(password)) {" in before[-260:]
    for text in (shell, _agent("listener/trail.go"), _agent("listener/shell.go"), _agent("listener/shellcmds.go")):
        assert not re.search(r'(?m)^\t"(os|os/exec|net/http|syscall)"|\bnet\.(Dial|Listen|Dialer|Lookup)', text)
    assert 'client.trails or row["breadcrumb"]["protocol"] != "ssh"' in inspect.getsource(trails.laid)


def test_the_update_check_tells_github_nothing_and_the_portal_is_told_nothing():
    import inspect

    from deceptionfield import releases
    from deceptionfield.api import me
    assert releases.HEADERS == {"User-Agent": "deceptionfield", "Accept": "application/vnd.github+json"}
    assert releases.URL.startswith("https://api.github.com/repos/") and "follow_redirects=False" in inspect.getsource(releases.tick)
    assert "version()" not in inspect.getsource(releases._ask)
    assert "None if portal else upkeep.version()" in inspect.getsource(me.me)


def test_a_session_alone_makes_no_lasting_access():
    import inspect

    from deceptionfield.api import me
    assert "mfa.require_recent(request)" in inspect.getsource(me.create_token)


def test_the_pillow_exception_holds_only_while_it_is_true():
    """CI ignores GHSA-rr9w-vmjp-9cg9 (ImageMath) because nothing that runs here uses ImageMath and no fixed Pillow is
    out. Either changing makes the exception wrong."""
    import importlib.util
    import re
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    if "GHSA-rr9w-vmjp-9cg9" not in (root / ".github/workflows/ci.yml").read_text("utf-8"):
        return
    locked = re.search(r'name = "pillow"\s+version = "([^"]+)"', (root / "uv.lock").read_text("utf-8"))[1]
    assert locked == "13.0.0", "Pillow moved on: take the exception out of ci.yml"
    reportlab = Path(importlib.util.find_spec("reportlab").origin).parent
    used = [str(p) for base in (root / "deceptionfield", reportlab) for p in base.rglob("*.py")
            if "ImageMath" in p.read_text("utf-8", errors="replace")]
    assert used == []


def test_mssp_022_023_a_file_alert_names_the_person_and_the_file():
    from deceptionfield import evidence, export, services
    source = __import__("inspect").getsource
    assert '"decoy": decoy' in source(export.record) and "evidence.decoy_file" in source(services.titled)
    assert evidence.decoy_file
    # Without cgo, os/user reads /etc/passwd only: a build with it, or a lookup without getent, brings the number back.
    names = _agent("filedecoy/watch_linux.go")
    assert "ask: getent" in names and "directory.name(uid" in names and '"/usr/bin/getent"' in names


def test_mssp_024_027_domain_system_folder_and_size():
    from deceptionfield import contracts, persona, wire
    from deceptionfield.api.canaries import PlaceIn
    assert "DEFAULT" in persona.GENERIC and not persona.GENERIC & set(persona.WORDS)
    assert "os" in contracts.Identity.model_fields and "IDENTITY_OS not in capabilities" in __import__("inspect").getsource(wire.for_capabilities)
    assert '"identity-os"' in _agent("listener/identity.go") and "location" in PlaceIn.model_fields
    # The plan and the report of it have one limit: a report the manager refuses is an agent gone silent.
    limit = lambda field: next(m.max_length for m in field.metadata if hasattr(m, "max_length"))  # noqa: E731
    assert {limit(contracts.Manifest.model_fields["listeners"]), limit(wire.Report.model_fields["listeners"]),
            limit(wire.Report.model_fields["reached"])} == {contracts.LISTENERS_MAX} and contracts.LISTENERS_MAX >= 128


def test_a_released_image_says_which_build_it_is():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    assert "DF_BUILD=${{ github.sha }}" in (root / ".github/workflows/release.yml").read_text("utf-8")
    assert "DF_BUILD=$DF_BUILD" in (root / "Dockerfile").read_text("utf-8")


def test_mssp_033_a_full_site_never_refuses_a_hit():
    from deceptionfield import canaries, room, services
    source = __import__("inspect").getsource
    assert "room.make(" in source(services.admit) and "quota reached" not in source(services) + source(canaries)
    assert "raise" not in source(room.make)  # It makes room or keeps the hit all the same.


def test_mssp_028_a_version_is_built_once_and_published_last():
    from pathlib import Path
    flow = (Path(__file__).resolve().parents[1] / ".github/workflows/release.yml").read_text("utf-8")
    assert "scripts/release_guard.py" in flow and "types: [published]" not in flow


def test_mssp_034_a_script_can_enrol_an_agent():
    from deceptionfield import cli
    from deceptionfield.models import EnrollmentToken
    assert "enroll-token" in cli._parser().format_help() and EnrollmentToken._meta.get_field("created_by").null


def test_mssp_030_a_bait_secret_and_bucket_are_found_by_what_was_read():
    from deceptionfield import tripwires
    from deceptionfield.cloud import gcp
    assert tripwires.BAIT_KINDS == ("gcp_secret", "gcp_bucket") and all(tripwires.READER[k] == "gcp" for k in tripwires.BAIT_KINDS)
    entry = {"serviceName": "secretmanager.googleapis.com", "methodName": "x.AccessSecretVersion",
             "resourceName": "projects/1/secrets/db-2/versions/1"}
    assert gcp._bait(entry, "acme-1") == ("gcp_secret", "acme-1/db-2")


def test_mssp_029_reach_is_known_and_an_agent_is_no_port_scanner():
    from ipaddress import ip_address
    from pathlib import Path
    from deceptionfield import reach
    from deceptionfield.models import DecoyTouch
    root = Path(__file__).parents[1]
    assert DecoyTouch._meta.get_field("last") and "Protected" not in (root / "console/src/labels.ts").read_text(encoding="utf-8")
    for address in ("8.8.8.8", "127.0.0.1", "169.254.169.254", "fe80::1", "100.64.0.1"):
        assert not reach._private(ip_address(address))
    agent = (root / "agent/internal/reach/reach.go").read_text(encoding="utf-8")
    assert "IsPrivate()" in agent and "maxTargets = 256" in agent


def test_mssp_031_the_agent_serves_https_and_an_older_one_is_not_sent_it():
    from deceptionfield import health
    from deceptionfield.wire import for_capabilities
    manifest = {"listeners": [{"id": "web", "protocol": "https", "port": 8443, "tarpit": True}], "placements": []}
    assert for_capabilities(manifest, {"http", "tarpit"})["listeners"] == []
    assert for_capabilities(manifest, {"https", "tarpit"}) == manifest
    assert health.LISTENER_STATE[True, True] == "ok"  # A certificate that cannot be used never takes the decoy down.


def test_mssp_032_a_password_planted_at_one_client_is_known_at_another_when_asked():
    from deceptionfield import elsewhere, policy
    from deceptionfield.models import Client
    assert Client._meta.get_field("any_bait").default is False
    assert policy.detail_rule("ftp", {"credential": {"match": elsewhere.MATCH}}) == "breadcrumb-followed"


def test_ci_waits_for_no_mac_and_still_checks_the_macos_code():
    from pathlib import Path
    ci = (Path(__file__).parents[1] / ".github/workflows/ci.yml").read_text("utf-8")
    assert "macos-latest" not in ci and "GOOS=darwin GOARCH=$arch go vet" in ci and "darwin/arm64" in ci


def _root():
    from pathlib import Path
    return Path(__file__).resolve().parents[1]


def test_mssp_035_a_repeat_is_its_readers_and_a_second_reader_is_named():
    agent = (_root() / "agent/internal/filedecoy/place.go").read_text("utf-8")
    assert "windows map[string]*openWindowState" in agent and 'Actor{User: name, Process: fmt.Sprintf("+%d more"' in agent


def test_mssp_036_a_lookup_that_never_ran_is_no_result():
    from deceptionfield.api.schemas import InsightsOut
    assert "lookup" in InsightsOut.model_fields
    assert "NotLookedUp" in (_root() / "console/src/pages/insights/Insights.tsx").read_text("utf-8")


def test_mssp_037_country_data_can_be_brought_by_hand():
    from deceptionfield.enrich import byhand
    assert byhand.fetch and byhand.load and "enrich load /in" in (_root() / "docs/enrichment.md").read_text("utf-8")


def test_mssp_038_a_client_has_its_own_link_address():
    from deceptionfield.models import Client
    assert Client._meta.get_field("canary_base").default == ""


def test_security_1_and_2_agents_take_only_a_signed_later_release():
    update = (_root() / "agent/internal/update/update.go").read_text("utf-8")
    assert "//go:embed release.keys" in update and "if !newer(offer.Version, current)" in update
    flow = (_root() / ".github/workflows/release.yml").read_text("utf-8")
    assert 'sh scripts/release-key.sh prove "${TAG#v}"' in flow and "secrets.DF_AGENT" not in flow


def test_security_3_the_agent_limits_what_a_manager_can_write():
    crumbs = (_root() / "agent/internal/crumbs/crumbs.go").read_text("utf-8")
    assert crumbs.count("return errNotAllowed") == 3
    assert "!m.allowed(f)" in (_root() / "agent/internal/filedecoy/place.go").read_text("utf-8")


def test_security_4_the_network_decoys_have_no_rights():
    main = (_root() / "agent/cmd/deceptionfield-agent/main.go").read_text("utf-8")
    assert "engine, stop := decoyProcess(" in main and "apart.Start(" in main
    unit = (_root() / "agent/internal/linuxsvc/unit.go").read_text("utf-8")
    assert all(cap in unit for cap in ("CAP_SETUID", "CAP_SETGID", "CAP_SYS_CHROOT"))


def test_security_5_a_backup_that_cannot_be_encrypted_is_not_written():
    script = (_root() / "deploy/backup.sh").read_text("utf-8")
    assert "-aes-256-gcm" in script and '[ "$ENCRYPTED" = false ] || err=$(encrypt' in script


def test_security_6_what_one_admin_cannot_do_alone():
    from deceptionfield import approvals, config
    assert {"agent_download_base", "agents.auto_update", "approvals.second_admin"} <= approvals.SETTINGS <= set(config.KEYS)
    for name in ("findings", "captures", "account"):
        assert "approvals.need(" in (_root() / f"deceptionfield/api/{name}.py").read_text("utf-8")


def test_security_7_what_comes_from_the_internet_meets_no_console():
    caddy = (_root() / "deploy/caddy/Caddyfile").read_text("utf-8")
    assert "reverse_proxy public:18720" in caddy and "manager:18720" not in caddy
    assert '"--only","public"' in (_root() / "deploy/compose.yaml").read_text("utf-8")


def test_security_8_an_update_goes_to_a_few_machines_first():
    from deceptionfield import agentupdate, config
    assert config.KEYS["agents.update_wait_hours"].default == 24
    assert "rollout.due(sensor)" in __import__("inspect").getsource(agentupdate.offer)


def test_security_9_a_password_somebody_chose_is_said_to_look_real():
    from deceptionfield import tripwires
    assert tripwires.chosen("Summer2026!!") and not tripwires.chosen("xK7mQ2vRt9LpZs!4")

# --- 0.2.6 -----------------------------------------------------------------------------------------------------------

def _go(name):
    return (_root() / "agent/internal/listener" / name).read_text("utf-8")


def test_026_what_a_client_sends_cannot_unrecord_its_hit():
    from deceptionfield import capture
    creds = _go("creds.go")
    assert f"detailMax       = {capture.DETAIL_MAX}" in creds and "fit(d)" in creds
    # Files are kept in one place, which bounds them.
    assert not [n for n in ("ftp.go", "redis.go", "telnet.go", "shell.go") if "s.files = append" in _go(n)]


def test_026_every_password_of_a_connection_is_an_event():
    for name in ("telnet.go", "ftp.go", "redis.go", "maildecoys.go", "httpproto.go", "kubeapi.go", "dbdecoys.go"):
        assert "cv.signIn(" in _go(name), name
    assert "cred = protoCredential(" not in _go("ftp.go") + _go("redis.go") + _go("telnet.go") + _go("maildecoys.go")


def test_026_no_build_number_is_made_up():
    assert "versionHash" not in _go("persona.go") + _go("webdecoys.go") + _go("kubeapi.go")
    assert "http.TimeFormat" in _go("httpproto.go") and "time.RFC1123)" not in _go("httpproto.go")


def test_026_a_threshold_is_one_clients():
    from types import SimpleNamespace

    from deceptionfield import detections
    obs = SimpleNamespace(peer="203.0.113.9", sensor=SimpleNamespace(site_id="a1", site=SimpleNamespace(client_id="a")))
    assert all("sensor__site__client_id" in group(obs) for group in detections.GROUPS.values())


def test_026_a_planted_password_goes_before_every_rule_and_exception():
    from inspect import getsource

    from deceptionfield import services
    assert '"breadcrumb-followed" if planted(obs.detail) else finding_rule(' in getsource(services.finding_for)


def test_026_the_workers_jobs_stand_alone():
    from inspect import getsource

    from deceptionfield import export
    jobs = [line for line in getsource(export.minute).splitlines() if "(now" in line or ", now" in line]
    assert len(jobs) >= 10 and all(line.strip().startswith(("step(", "def ")) for line in jobs)


def test_026_health_notices_wait_in_the_queue():
    from inspect import getsource

    from deceptionfield import healthlog
    assert "_queue(" in getsource(healthlog.notify) and "_deliver" not in getsource(healthlog)


def _source(thing):
    return __import__("inspect").getsource(thing)


def test_s1_profile_edits_stay_inside_the_home_folder():
    """Every profile file is reached through an os.Root on the home folder. A plain os call on a path would follow a
    link of the user's as root."""
    import re
    crumbs = _agent("crumbs/crumbs.go")
    assert not re.search(r"os\.(Open|Create|Chown|Remove|Truncate|ReadDir|Stat|Lstat)", crumbs)
    assert crumbs.count("os.ReadFile(") == 2 == len(re.findall(r'os\.ReadFile\((?:m\.path|filepath\.Join\(dir, "crumbs\.json"\))\)', crumbs))
    assert crumbs.count("os.WriteFile(") == 1 and "os.WriteFile(tmp" in crumbs  # The ledger, in the agent's own folder.
    home = _agent("crumbs/home.go")
    assert "os.O_EXCL" in home and "f.Chown(" in home and not re.search(r"os\.(Open|OpenFile|Create|Chown|Remove|ReadFile|WriteFile)\(", home)


def test_s2_every_change_of_a_factor_asks_for_a_recent_one():
    import re

    from deceptionfield.api import account, api
    changing = {"begin_app", "confirm_app", "passkey_options", "add_passkey", "new_codes", "remove_factor", "reset_factors"}
    routes = {op.view_func.__name__: op.view_func for prefix, router in api._routers for path, view in router.path_operations.items()
              for op in view.operations if "GET" not in op.methods and "/mfa" in prefix + path}
    assert set(routes) == changing | {"step_up_options", "step_up"}  # A new one has to be thought about here.
    for name in changing:
        assert re.search(r"_present\(request\)|mfa\.require_recent\(request\)", _source(routes[name])), name
    assert "mfa.enrolled(request.auth)" in _source(account._present)


def test_s3_and_s5_the_second_admin_sees_what_changes_and_where_the_manager_is_reached():
    from deceptionfield import approvals
    from deceptionfield.models import Approval
    assert Approval._meta.get_field("changes") and {"public_url", "trusted_proxies", "hosts"} <= approvals.SETTINGS
    assert approvals._section_changes({"secret_file": "db:x"}, {"secret_file": {"secret": "hush"}}) == [
        {"field": "Client secret", "before": "set", "after": "changed"}]
    assert "<Changes of={r} />" in (_root() / "console/src/pages/settings/Approvals.tsx").read_text("utf-8")


def test_s4_and_s9_an_admin_that_is_off_is_still_one_and_nothing_lasting_comes_from_a_copied_session():
    from deceptionfield.api import account, feeds, invitations
    assert "is_org_admin(user)" not in _source(account) and "_runs_the_install(user)" in _source(account.reset_factors)
    assert "_runs_the_install(user)" in _source(account._set_active) and '"deactivate"' in _source(account._set_active)
    for view in (feeds.create_token, invitations.create_invitation, account._set_active):
        assert "mfa.require_recent(request)" in _source(view)


def test_s6_the_limits_of_uploads_hold_for_every_part():
    from deceptionfield import uploads
    assert "index == 0" not in _source(uploads.receive) and "_make_room(" in _source(uploads.receive)
    assert uploads.UPLOAD_MAX < uploads.HELD_BYTES <= 64 << 20 and uploads.HELD_FILES < uploads.DAILY_FILES


def test_s7_a_good_update_is_tried_again_and_one_client_holds_it_for_nobody_else():
    from deceptionfield import agentupdate, rollout
    update = _agent("update/update.go")
    assert "s.First.Add(RollbackAfter)" in update and "since < RetryAfter" in update and "now.Sub(s.At) >" not in update
    assert f'"{agentupdate.AGAIN}"' in _agent("agent/info.go") and 'json:"again,omitempty"' in _agent("wire/wire.go")
    assert "sensor.site.client_id" in _source(rollout.due)


def test_s8_the_walk_over_the_writing_routes_is_there():
    walk = (_root() / "tests/api/test_audit_coverage.py").read_text("utf-8")
    assert "def test_every_writing_route_leaves_an_audit_entry" in walk and "api._routers" in walk


def test_s10_s11_s12_what_a_manager_or_a_decoy_in_the_wrong_hands_still_cannot_do():
    limits = _agent("filedecoy/limits.go")
    assert all(ending in limits.split() or f" {ending}`" in limits for ending in ("pyzw", "wsb", "mobileconfig"))
    assert "r.newKeys >= newKeysMax" in _agent("apart/remote.go")
    threat = (_root() / "docs/threat-model.md").read_text("utf-8")
    assert "refuses an image whose signature does not verify" not in threat and "NOT VERIFIED" in threat


def _console(*parts):
    return _root().joinpath("console", "src", *parts).read_text("utf-8")


def test_settings_keep_what_is_typed():
    """0.2.6, C1, C8, C9: a list, a map, addresses or a certificate is read when it is saved and never at a key; a reload
    with the same values keeps every draft; a certificate is checked; and no page leaves an empty window."""
    from deceptionfield import config
    page = _console("pages", "settings", "Settings.tsx")
    assert "onChange={(e) => set(e.target.value.split(" not in page and "readFields(" in page and "new Typed(" in page
    assert "JSON.stringify(a) === JSON.stringify(b)" in _console("useDraft.ts")
    assert "type(subjects" in _console("pages", "settings", "Settings.test.tsx")  # Typed a character at a time.
    with pytest.raises(ValueError, match="PEM"):
        config._authority("-----BEGIN CERTIFICATE-----MIIB-----END CERTIFICATE-----")
    assert "<ErrorBoundary at=" in _console("components", "Layout.tsx") and "<ErrorBoundary>" in _console("App.tsx")


def test_a_large_incident_stays_workable():
    """0.2.6, C3: findings come in pages, and a move writes them all in one statement."""
    import inspect

    from deceptionfield import incidents
    from deceptionfield.api import incidents as api
    move = inspect.getsource(incidents.move)
    assert "_move_findings(" in move and "for finding in" not in move
    assert "[:limit + 1]" in inspect.getsource(api._timeline) and "_timeline(" in inspect.getsource(api.detail)
    assert "useFindings(" in _console("pages", "Incident.tsx")


def test_a_day_of_incidents_can_be_worked_through():
    """0.2.6, C7 and C13: filters in the address, a list that is as it was left, and resolving many at once, bounded,
    one message for people."""
    import inspect

    from deceptionfield import incidents, notify
    page = _console("pages", "Incidents.tsx")
    assert "readFilters(params)" in page and "wasLeft(" in page and "<ResolveMany" in page
    assert f"const PER_CALL = {incidents.AT_ONCE_MAX};" in _console("pages", "incidents", "ResolveMany.tsx")
    assert "transaction.atomic()" in inspect.getsource(incidents.resolve_many)
    assert not set(notify.PEOPLE_TYPES) & set(notify.MIRRORING_TYPES)


def test_a_changed_plan_can_be_applied_to_running_agents():
    """0.2.6, C2: shown first, applied to the agents picked, audited, and the console says no more than is true."""
    import inspect

    from deceptionfield import planapply
    apply = inspect.getsource(planapply.apply)
    assert "sensor.generation != generation" in apply and '"client.plan.apply"' in apply and "select_for_update()" in apply
    assert "services.change(" not in inspect.getsource(planapply.preview) + inspect.getsource(planapply.compare)
    assert "<PlanSection" in _console("pages", "ClientDetail.tsx")
    assert "from their Agents page" not in _console("pages", "onboard", "PlanStep.tsx")


def test_an_upgrade_takes_the_deploy_files():
    """0.2.6, C5: the steps in the documentation and in the console bring backup.sh with them, and health notices a
    certificate that changes nothing."""
    import inspect

    from deceptionfield import upkeep
    docs = (_root() / "docs" / "backups.md").read_text("utf-8")
    upgrade, console = docs[docs.index("### Upgrade"):], _console("pages", "settings", "Updates.tsx")
    for text in ('DF_HOME="$PWD" DF_UPDATE_FILES=1 sh install.sh', "docker compose up -d --force-recreate", "backup now"):
        assert text in upgrade and text in console, text
    assert "_readable(" in inspect.getsource(upkeep.status)


def test_waiting_for_a_second_admin_is_said():
    """0.2.6, C6: whoever is refused reads why, and whoever can approve is told."""
    from deceptionfield.api import me
    assert "approvals.waiting_for(" in (_root() / "deceptionfield" / "api" / "me.py").read_text("utf-8") and me.router
    assert "reason(e," in _console("pages", "incident", "Evidence.tsx")
    capture = _console("pages", "incident", "Capture.tsx")
    assert "download(`/captures/" in capture and "href={`/api/v1/captures" not in capture
    assert "/approvals/waiting" in _console("components", "Layout.tsx")


def test_operations_and_sources_count_in_the_database():
    """0.2.6, C10 and C11: placements by the page, and a source's figures from all of its hits."""
    import inspect

    from deceptionfield import sources
    from deceptionfield.api import operations
    placements = inspect.getsource(operations.placements)
    assert "revision_set" not in placements and "PAGE" in placements
    assert "[:5000]" not in inspect.getsource(sources) and "MATERIALIZED" in inspect.getsource(sources._tried)
    assert "<Pager" in _console("pages", "ops", "Lists.tsx").split("export function OpsPlacements")[1]


def test_a_blocklist_and_a_membership_can_be_changed_in_the_console():
    """0.2.6, C12: what the API does and the documentation says, the console does too."""
    from deceptionfield import feeds
    page = _console("pages", "settings", "Feeds.tsx")
    assert f"const LIMIT_MAX = {feeds.LIMIT_MAX:_};" in page and 'api("PUT", `/feeds/settings/blocklists/' in page
    assert 'api("DELETE", `${base}/members/' in _console("pages", "ClientDetail.tsx")


def test_connectors_are_added_in_settings():
    """0.2.6, C4: the console sends nobody to manager.toml for a connector, and says what a block there hides."""
    assert "[cloud." not in _console("pages", "client", "Tripwires.tsx") and "/settings?tab=cloud" in _console("pages", "client", "Tripwires.tsx")
    assert "view.hidden" in _console("pages", "settings", "Settings.tsx")
    assert 'hidden_names("cloud")' in (_root() / "deceptionfield" / "upkeep.py").read_text("utf-8")


# --- 0.2.6-hotfix ----------------------------------------------------------------------------------------------------

def test_mssp_039_only_bait_is_held_and_every_opening_is_answered():
    """The opening waits for its name. Nothing but bait may wait, and every question of the kernel gets a yes."""
    hold = _agent("filedecoy/hold_linux.go")
    assert "fanEventOnChild" not in hold and "filepath.Dir" not in hold  # A folder's other files are other people's.
    answer = hold.split("func (h *holder) answer(")[1].split("\n}\n")[0]
    assert "return" not in answer.split("f.Write(reply[:])")[0] and "userName" not in answer and "fanAllow" in answer
    assert "w.hold.add(tmpPath)" in _agent("filedecoy/watch_linux.go")
    # Its tests need root, and are skipped without: CI runs all of the package's as root, whatever they are called.
    ci = (_root() / ".github/workflows/ci.yml").read_text("utf-8")
    assert "DF_REQUIRE_PRIVILEGED=1 go test -count=1 -v ./internal/filedecoy/\n" in ci


def test_mssp_040_what_waits_follows_its_destination():
    from inspect import getsource

    from deceptionfield import export
    assert 'step("settle", settle)' in getsource(export.work) and "SWITCHED_OFF" in getsource(export.settle)


def test_no_kernel_build_is_made_up():
    persona = _go("persona.go")
    assert "KernelBuild = fmt.Sprintf" not in persona and persona.count(" SMP ") == 15


# --- 0.2.7 -----------------------------------------------------------------------------------------------------------

def test_mssp_045_the_decoys_process_opens_no_connection():
    work = _agent("apart/work.go").split("func Work(")[1].split("\n}\n")[0]
    assert work.index("keepIn()") < work.index("newLink(")  # Before it reads a byte from anybody.
    from deceptionfield.contracts import PORTLESS, PROTOCOLS
    asked = _agent("apart/protocols_test.go")
    missing = [p for p in PROTOCOLS if p not in PORTLESS and f'"{p}":' not in asked]
    assert not missing, f"Ask these decoys as well: they have to answer from that process too: {missing}"
    ci = (_root() / ".github/workflows/ci.yml").read_text("utf-8")
    assert ci.count("CGO_ENABLED=0 DF_REQUIRE_PRIVILEGED=1 go test -count=1 -v ./internal/apart/\n") == 2  # Both processors.


def test_mssp_046_the_owners_limits_come_before_everything_a_manager_says():
    run = _agent("agent/agent.go").split(") run(ctx ")[1].split("\n}\n")[0]
    for part, used in ((run.split("state.LoadDesired(")[1].split("sh := &shipper")[0], "engine.SetCapture("),
                       (run.split("updates.synced()")[1], "engine.SetCapture(")):
        assert part.index("d = s.within(d)") < part.index(used) < part.index("slices.apply(")


def test_mssp_047_a_hit_reaches_the_machines_own_log_first_hand():
    """Every hit goes through agent.Sink; no answer of a manager touches the log; no password is in its lines."""
    agent = _agent("agent/agent.go")
    assert "Hits.Hit(ev)" in agent.split("func Sink(")[1].split("\n}\n")[0]
    log = _agent("hitlog/hitlog.go")
    assert "wire.Desired" not in log and "Password" not in log and "case l.lines <- " in log


def test_mssp_041_an_agent_that_stands_still_is_ended():
    unit = _agent("linuxsvc/unit.go")
    for line in ("WatchdogSec=30", "WatchdogSignal=SIGKILL", "NotifyAccess=main"):
        assert f'line("{line}")' in unit and f"\n{line}\n" in (_root() / "docs/agent.md").read_text("utf-8").replace("\r\n", "\n")
    assert "tests/test_service_e2e.py" in (_root() / ".github/workflows/ci.yml").read_text("utf-8")


def test_mssp_044_every_request_of_an_agent_is_noted_before_it_is_served():
    from inspect import getsource

    from deceptionfield import wire
    served = getsource(wire.wire)
    assert served.index("runs.note(") < served.index('if operation == "captures"')
    assert "req.Header.Set(RunHeader, c.run)" in _agent("wire/client.go")


def test_mssp_042_health_that_is_over_ends():
    from deceptionfield import healthlog
    assert set(healthlog.ENDED) == set(healthlog.KINDS) - {"room"}  # A new kind says how it ends. A site never goes alone.
    assert not any(state in bad for state in healthlog.ENDED.values() for bad in healthlog.BAD.values())


def test_whoever_makes_it_quieter_is_heard():
    """0.2.7, question 11. Every change of a plan passes services.change, and the last word to a destination that is
    switched off is not withdrawn with the rest of what waits for it."""
    from inspect import getsource

    from deceptionfield import approvals, export, incidents, quiet, services
    from deceptionfield.api import destinations, fleet
    assert "quiet.plan(" in getsource(services.change) and "quiet.EVENT" in getsource(export.settle)
    for where in (incidents.expect, destinations.save_destination, destinations.set_routing, fleet.revoke_sensor):
        assert "quiet.said(" in getsource(where)
    assert "config.value" not in getsource(quiet)  # No setting turns it off.
    assert "approvals.quieting" in approvals.SETTINGS


def test_a_blocklist_can_ask_for_a_second_witness():
    from deceptionfield import feeds
    assert "seen_by(" in str(__import__("inspect").getsource(feeds.addresses)) and "min_sensors" in _console("pages", "settings", "Feeds.tsx")


def test_mssp_049_the_second_release_key_counts():
    """Any listed key is enough, and the guide says what that means when one is lost or stolen."""
    update = _agent("update/update.go")
    assert "slices.ContainsFunc(keys" in update and "//go:embed release.keys" in update
    guide = (_root() / "docs/compromise.md").read_text("utf-8")
    assert "any one of them is enough" in guide and "release-key.sh new" in guide


def test_a_new_passkey_can_be_read_by_the_release_before(rf, django_user_model, db):
    """webauthn 3 offers ES384 first, which the webauthn 2 of 0.2.6-hf does not take."""
    from deceptionfield import mfa
    request = rf.get("/", HTTP_HOST="localhost")
    request.session = {}
    options = mfa.registration_options(request, django_user_model.objects.create_user("p"))
    assert [row["alg"] for row in options["pubKeyCredParams"]] == [-8, -7, -257]


def test_what_a_decoy_process_says_is_bounded():
    """Found while closing gap 45: one event of 17 MB, and the agent never started again."""
    assert "c.link.most, c.link.mostOf = noteMax, callMax" in _agent("apart/remote.go") and "len(body) > hitMax" in _agent("apart/remote.go")
    spool = _agent("spool/spool.go")
    assert "s.bytes+len(line) >= bytesMax" in spool and "bufio.NewScanner" not in spool
    assert "FuzzLink" in (_root() / ".github/workflows/ci.yml").read_text("utf-8")


def test_the_service_lets_the_decoys_lock_themselves_in():
    """Found by CI's real systemd before 0.2.7: the service file forbade chroot, so from 0.2.5-hotfix on the decoys kept
    the agent's rights under it. The service's own test needs root and systemd; this one says what must stay."""
    unit = _agent("linuxsvc/unit.go")
    assert "fanotify_init fanotify_mark chroot" in unit and "CAP_SYS_CHROOT" in unit and "CAP_KILL" not in unit
    assert 'found["apart"] == {"on": True' in (_root() / "tests/test_service_e2e.py").read_text("utf-8")
    assert "end(k.cmd.Process)" in _agent("apart/remote.go")
