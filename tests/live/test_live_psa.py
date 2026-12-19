"""ConnectWise, Autotask and HaloPSA against a real (trial or sandbox) instance: the adapter's own calls, in the
order a ticket lives. One ticket titled `[DF-INC-<uuid>] Deceptionfield test notice` is made, found again by its
marker (the search every redelivery relies on, so that an incident never gets a second ticket), noted, closed,
reopened, closed again, and deleted where the vendor's API can delete a ticket.

Skipped unless the instance's variables are set: README.md lists them and the API member each needs."""
import httpx
import pytest

from conftest import account, quiet, sample_notice

REMOVABLE = {"connectwise": "/service/tickets/{id}", "halopsa": "/api/Tickets/{id}"}  # Autotask deletes no ticket.


def connectwise(secret):
    env = account("CONNECTWISE", "URL", "COMPANY_ID", "PUBLIC_KEY", "PRIVATE_KEY", "CLIENT_ID", "BOARD_ID",
                  "COMPANY", "CLOSE_STATUS", "REOPEN_STATUS")
    return ({"type": "connectwise", "url": env["url"], "company_id": env["company_id"],
             "public_key": env["public_key"], "client_id": env["client_id"],
             "private_key_file": secret("cw.key", env["private_key"])},
            {"board_id": int(env["board_id"]), "company": env["company"], "close_status": env["close_status"],
             "reopen_status": env["reopen_status"]})


def autotask(secret):
    env = account("AUTOTASK", "USERNAME", "INTEGRATION_CODE", "SECRET", "QUEUE_ID", "COMPANY_ID", "PRIORITY",
                  "CLOSE_STATUS", "REOPEN_STATUS", optional=("URL",))
    url = env["url"]
    if not url:  # The account's zone, as Autotask's documentation says to find it. No credentials are sent.
        zone = quiet(lambda: httpx.get("https://webservices.autotask.net/atservicesrest/v1.0/zoneInformation",
                                       params={"user": env["username"]}, timeout=30))
        assert zone.status_code == 200
        url = zone.json()["url"].rstrip("/") + "/V1.0"
    return ({"type": "autotask", "url": url, "username": env["username"],
             "integration_code": env["integration_code"], "secret_file": secret("at.secret", env["secret"])},
            {name: int(env[name]) for name in ("queue_id", "company_id", "priority", "close_status",
                                               "reopen_status")})


def halopsa(secret):
    env = account("HALOPSA", "URL", "AUTH_URL", "CLIENT_ID", "CLIENT_SECRET", "TICKETTYPE_ID", "CUSTOMER_ID",
                  "CLOSE_STATUS", "REOPEN_STATUS")
    return ({"type": "halopsa", "url": env["url"], "auth_url": env["auth_url"], "client_id": env["client_id"],
             "client_secret_file": secret("halo.secret", env["client_secret"])},
            {"tickettype_id": int(env["tickettype_id"]), "client_id": int(env["customer_id"]),
             "close_status": int(env["close_status"]), "reopen_status": int(env["reopen_status"])})


@pytest.mark.parametrize("vendor", [connectwise, autotask, halopsa], ids=lambda vendor: vendor.__name__)
def test_one_ticket_through_its_whole_life(vendor, secret):
    from deceptionfield import channels, destconfig, psa

    profile, options = vendor(secret)
    config = destconfig.merge(profile, options)
    assert psa.probe(config) == "Access confirmed"  # The console's test: an authenticated read.
    body = sample_notice()
    marker = psa._mark(body["incident"]["uid"])

    def mine(adapter):
        return [ticket for ticket, summary in adapter.search(marker) if summary.startswith(marker)]

    with channels.http_client() as client:
        adapter = psa.ADAPTERS[config["type"]](config, client, channels.now())
        assert mine(adapter) == []
        ticket = adapter.create(body)
        try:
            # What a redelivery does after an answer was lost: it finds this ticket, and makes no other.
            assert mine(adapter) == [ticket]
            note = sample_notice("raised")
            note["incident"]["uid"] = body["incident"]["uid"]
            adapter.note(ticket, note)
            adapter.close(ticket)
            assert mine(adapter) == [ticket]  # A closed ticket is still found: a reopened incident reuses it.
            adapter.reopen(ticket)
            assert mine(adapter) == [ticket]
        finally:
            adapter = psa.ADAPTERS[config["type"]](config, client, channels.now())  # A fresh time budget.
            quiet(lambda: adapter.close(ticket))
            path = REMOVABLE.get(config["type"])
            if path:
                quiet(lambda: adapter.call("DELETE", adapter.url(path.format(id=ticket))))
