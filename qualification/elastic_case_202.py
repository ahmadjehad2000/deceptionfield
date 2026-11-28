"""Exercise site analyst routes for findings with previously reconciled live native alerts."""
import json
import os
from html.parser import HTMLParser
from pathlib import Path
import secrets
import sys
from urllib.parse import urlencode, urlsplit

lab=Path(sys.argv[1]).resolve()
os.environ.update(DECEPTIONFIELD_CONFIG=str(lab/"manager.toml"),DJANGO_SETTINGS_MODULE="deceptionfield.settings")
import django
django.setup()
from django.contrib.auth import get_user_model
from django.test import Client
from deceptionfield.models import Membership

class Page(HTMLParser):
    def __init__(self, response):
        super().__init__()
        assert response.status_code==200
        self.links=[]
        self.inputs={}
        self.feed(response.content.decode())
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=="a" and "href" in a:
            self.links.append(a["href"])
        if tag=="input" and a.get("name"):
            self.inputs[a["name"]]=a.get("value","")

password=secrets.token_urlsafe(32)
user=get_user_model().objects.create_user(username="qualification-analyst",password=password)
Membership.objects.create(site_id="qual",role="analyst",user=user)
client=Client(enforce_csrf_checks=True,HTTP_HOST="127.0.0.1")
login=Page(client.get("/login/"))
assert client.post("/login/",{"username":user.username,"password":password,
                              "csrfmiddlewaretoken":login.inputs["csrfmiddlewaretoken"]}).status_code==302
def case_get(link):
    return Page(client.get(link.split("#")[0]))
def post(url,form,data):
    response=client.post(url,{**data,"previous":form.inputs["previous"],"csrfmiddlewaretoken":form.inputs["csrfmiddlewaretoken"]})
    assert response.status_code==302
receipts=json.loads((lab/"reader-evidence.json").read_text())
evidence=json.loads((lab/"evidence.json").read_text())["rows"]
results=[]
for receipt in receipts:
    rf=receipt["finding"]
    local_rule=next(r["local_rule"] for r in evidence if r["finding"]==rf)
    queue="/cases/?"+urlencode({"site":"qual","q":rf})
    page=case_get(queue)
    case=f"/findings/{rf[3:]}/case/"
    link=next(h for h in page.links if urlsplit(h).path==case)
    selected=case_get(link)
    packet_path=next(h for h in selected.links if h.endswith("/packet/"))
    packet=client.get(packet_path).json()
    source=packet["observation"]["source"]
    assert source in selected.links
    raw=client.get(source)
    assert raw.status_code==200 and receipt["event_id"].encode() in raw.content
    post(case,selected,{"action":"accept"})
    accepted=client.get(packet_path).json()["case"]["latest"]
    assert accepted["state"]=="accepted" and accepted["actor"]==user.username
    page=case_get(case)
    edit_link=next(h for h in page.links if "mode=next" in h)
    note="Synthetic SOC verification. Elastic native alert "+receipt["alert_id"]
    post(case,case_get(edit_link),{"action":"next","next_action":note})
    close_link=next(h for h in case_get(case).links if "mode=close" in h)
    why="Isolated qualification. Reconciled source event and exact Elastic alert ancestor."
    post(case,case_get(close_link),{"action":"close","closure_reason":why})
    packet=client.get(packet_path).json()
    latest=packet["case"]["latest"]
    assert (latest["state"],latest["actor"],latest["closure_reason"],latest["next_action"])==("closed",user.username,why,note)
    assert packet["observation"]["event_id"]==receipt["event_id"] and packet["rule"]["id"]==local_rule
    results.append(dict(finding=rf,local_rule=local_rule,queue=queue,case=case,source=source,event_id=receipt["event_id"],
                        receiver_alert_id=receipt["alert_id"],packet=packet_path,accepted=accepted,latest=latest,
                        tested_html_link_hops={"filtered_queue_to_observation":2,"finding_case_to_observation":1}))
(lab/"case-evidence.json").write_text(json.dumps(dict(analyst=user.username,site="qual",cases=results,
    method="Django HTTP client, credentialed login, CSRF enforced, links followed from returned HTML; no browser rendering"),indent=2)+"\n")
print("Authenticated case acceptance, recorded receiver note, closure and packet readback:",len(results))
