"""Run with python -m django test qualification.dashboard_acceptance against disposable PostgreSQL."""
import csv
import json
import os
import tempfile
from datetime import timedelta
from pathlib import Path
from uuid import uuid4

from django.conf import settings
from django.contrib.auth.models import Permission, User
from django.contrib.staticfiles.testing import StaticLiveServerTestCase
from django.db import connection
from django.test import TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from deceptionfield.dashboard_ops import ingress, reconciliation
from deceptionfield.geography import country
from deceptionfield.label_import import validate
from deceptionfield.models import Delivery, IndexWindow, Membership, NetworkLabelSet, Observation, Revision, SearchRequest, Sensor, Site
from deceptionfield.network_labels import NetworkLabels


def fixture(client):
    user = User.objects.create_user("fixture-operator")
    dev = Site.objects.create(pk="dev")
    Membership.objects.create(user=user, site=dev, role="operator")
    sensor = Sensor.objects.create(pk="dev-web",site=dev,credential="fixture")
    manifest = dict(site="dev",sensor=sensor.pk,assets={},placements=[],exceptions=[],
                    listeners=[dict(id="web",protocol="http",port=8080)],schema_version=1)
    rev = Revision.objects.create(sensor=sensor,digest="fixture",manifest=manifest)
    moment = timezone.now()
    sensor.desired = rev
    sensor.seen = moment
    sensor.report = {"backlog":2, "oldest_pending":(moment-timedelta(minutes=3)).isoformat(),
                     "listeners":{"web":{"ready":True,"actual":rev.pk,"port":8080}}}
    sensor.save()
    for peer in ["8.8.8.8","::ffff:8.8.8.8","10.0.0.1","2001:db8::1"]:
        Observation.objects.create(sensor=sensor,revision=rev,event_id=uuid4(),observed=moment-timedelta(minutes=2),
            peer=peer,peer_topology="intermediary" if peer.startswith("::ffff") else "direct",listener="web",action="GET",outcome="served")
    client.force_login(user)
    return user, dev, sensor


@override_settings(CONFIG={"destinations":{}, "destination_profiles":{"archive":{"type":"ndjson","path":"fixture.ndjson"}}})
class DashboardTests(TestCase):
    def setUp(self):
        self.user, self.dev, self.sensor = fixture(self.client)

    def test_geolocation_and_drilldown(self):
        self.assertEqual(self.client.get("/home/").url,"/cases/?site=dev")
        for dimension in ("site","sensor","country","protocol"):
            response = self.client.get("/geolocation/",{"group":dimension,"protocol":"http"})
            self.assertEqual(response.context["total"],4)
            self.assertEqual(response.context["distinct"],3)
        args = dict(ip="8.8.8.8",country=country("8.8.8.8"),source="dev-web",listener="web",action="GET",outcome="served")
        response = self.client.get("/geolocation/",args)
        self.assertEqual(response.context["selected"]["proxy"],1)
        self.assertEqual(response.context["groups"][0]["count"],2)
        self.assertEqual(response.context["events"].paginator.count,2)
        self.assertContains(response,"The original client location is unknown")
        self.assertContains(self.client.get("/geolocation/?protocol=ssh"),"No retained observations matched")
        self.assertEqual(country("10.0.0.1"),"private")
        self.assertEqual(country("2001:db8::1"),"reserved")
        self.assertEqual(SearchRequest.objects.count(),0)
        Site.objects.create(pk="hidden")
        for url in ("/geolocation/?site=hidden","/configure/?site=hidden","/operations/?site=hidden","/geolocation/?sensor=hidden"):
            self.assertEqual(self.client.get(url).status_code,404)
        query = self.client.get("/geolocation/?period=bogus")
        self.assertEqual(query.status_code,404)

    def test_page_bounds_and_query_growth(self):
        url = "/geolocation/?group=protocol"
        self.client.get(url)
        with CaptureQueriesContext(connection) as first:
            self.client.get(url)
        moment = timezone.now()-timedelta(minutes=3)
        Observation.objects.bulk_create([Observation(sensor=self.sensor,revision_id=self.sensor.desired_id,event_id=uuid4(),
            observed=moment,peer=f"10.1.1.{i}",listener="web",action="GET",outcome="served") for i in range(1,101)])
        with CaptureQueriesContext(connection) as second:
            response = self.client.get(url+"&page=4")
        self.assertLessEqual(len(second),len(first)+1)
        self.assertEqual(response.context["distinct"],103)
        self.assertEqual(len(response.context["rows"]),13)
        print("IP dashboard SQL queries, 3 and 103 peers:",len(first),len(second))

    def test_closed_windows_and_delivery(self):
        end = timezone.now().replace(minute=0,second=0,microsecond=0)
        for offset,expected,indexed in ((1,0,0),(2,5,4),(3,4,4)):
            IndexWindow.objects.create(site=self.dev,start=end-timedelta(hours=offset),end=end-timedelta(hours=offset-1),
                expected=expected,indexed=indexed,missing=expected-indexed,duplicates=0,unexpected=0)
        result = reconciliation(["dev"],end,24)
        self.assertEqual([r["state"] for r in result[-4:]],["No comparison","Matched","Mismatch","Quiet"])
        self.assertEqual(reconciliation(["dev","missing"],end,1)[0]["state"],"Partial coverage")
        self.assertEqual(len(reconciliation(["dev"],end,168)),7)
        job = Delivery.objects.create(evidence=Observation.objects.first(),destination="archive",state="written")
        response=self.client.get("/operations/")
        self.assertContains(response,"No guard report")
        self.assertEqual(response.context["capacity"][0]["fleet"]["backlog"],2)
        self.assertIsNone(response.context["capacity"][0]["delivery"]["verified"])
        job.verified=timezone.now()
        job.save()
        self.assertContains(self.client.get("/configure/"),"Exact receipt recorded")
        self.assertEqual(SearchRequest.objects.count(),0)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            with override_settings(CONFIG_PATH=path/"manager.toml", CONFIG={"ingress_guard_files":{"dev":"guard.json"}}):
                stamp=timezone.now()
                (path/"guard.json").write_text(json.dumps(dict(site="dev",state="latched",at=stamp.isoformat())))
                self.assertEqual(ingress("dev",stamp),"Latched · ingress held")
                self.assertIn("stale",ingress("dev",stamp+timedelta(minutes=6)))

    def test_guided_setup_permissions_and_growth(self):
        url="/configure/"
        self.assertEqual(self.client.post(url,{"action":"create","name":"new-site"}).status_code,403)
        self.user.user_permissions.add(Permission.objects.get(codename="add_site",content_type__app_label="deceptionfield"))
        self.assertEqual(self.client.post(url,{"action":"create","name":"new-site"}).url,"/configure/?site=new-site")
        self.assertContains(self.client.get(url+"?site=new-site"),"No sensors enrolled")
        for sensor in ("new-one","new-two"):
            enrolled=self.client.post("/sensors/enroll/",dict(site="new-site",name=sensor))
            self.assertEqual(enrolled.status_code,200)
            self.assertEqual(enrolled["Cache-Control"],"no-store")
        setup=self.client.get(url+"?site=new-site")
        self.assertContains(setup,"Preview deployment",count=2)
        dep="/deployments/new-one/?site=new-site"
        preview=self.client.post(dep,dict(operation="plan",starter="http",generation="0"))
        self.assertContains(preview,"Apply preview")
        self.assertIsNone(Sensor.objects.get(pk="new-one").desired_id)
        ticket=preview.context["ticket"]
        self.assertEqual(self.client.post(dep,dict(operation="apply",generation=0,ticket=ticket)).status_code,302)
        self.assertContains(self.client.get(url+"?site=new-site"),"Verify listener readiness")
        for name in ("first","second"):
            result=self.client.post("/destinations/?site=new-site",dict(op="save",name=name,site="new-site",previous=0,profile="archive"))
            self.assertIn(result.status_code,(200,302))
        self.assertContains(self.client.get(url+"?site=new-site"),"second")
        self.assertEqual(Sensor.objects.filter(site_id="new-site").count(),2)
        Membership.objects.filter(user=self.user,site=self.dev).update(role="viewer")
        self.assertEqual(self.client.post("/sensors/enroll/",dict(site="dev",name="denied")).status_code,403)

    def test_multi_site_counts_and_access(self):
        other = Site.objects.create(pk="other")
        sensor = Sensor.objects.create(pk="other-sensor", site=other, credential="second-fixture")
        rev = Revision.objects.create(sensor=sensor, manifest=self.sensor.desired.manifest,digest="other-revision")
        for i in range(10):
            Observation.objects.create(sensor=sensor,revision=rev,peer="8.8.8.8",event_id=uuid4(),
                observed=timezone.now()-timedelta(minutes=4),listener="web",action="GET",outcome="served")
        scoped="/geolocation/?q=8.8.8.8&site="
        self.assertEqual(self.client.get(scoped).context["total"],2)
        Membership.objects.create(user=self.user,site=other,role="viewer")
        data=self.client.get(scoped).context
        self.assertEqual((data["distinct"],data["total"]),(1,12))
        self.assertEqual(self.client.get(scoped+"&site=other").context["total"],10)
        Membership.objects.filter(user=self.user,site=other).delete()
        self.assertEqual(self.client.get("/geolocation/?site=other&ip=8.8.8.8").status_code,404)

    def test_empty_diagnoses_and_missing_country_database(self):
        from pathlib import Path
        import tempfile
        with tempfile.TemporaryDirectory() as missing, override_settings(CONFIG={"country_database":{"directory":missing,"date":"test"}}):
            response=self.client.get("/geolocation/")
            self.assertContains(response,"Configure country database")
            self.assertEqual(response.context["total"],4)
        Observation.objects.update(observed=timezone.now()-timedelta(days=2))
        response=self.client.get("/geolocation/?period=1h")
        self.assertContains(response,"View that period")
        self.assertEqual(self.client.get(response.context["empty"][2]).context["total"],4)
        Observation.objects.all().delete()
        self.assertContains(self.client.get("/geolocation/"),"Inspect listener readiness")
        Sensor.objects.update(seen=timezone.now()-timedelta(days=3))
        self.assertContains(self.client.get("/geolocation/"),"Inspect sensor health")
        Sensor.objects.update(retired=True)
        self.assertContains(self.client.get("/geolocation/"),"Enroll first sensor")
        Membership.objects.filter(user=self.user).delete()
        self.assertContains(self.client.get("/geolocation/"),"No assigned sites")

    def test_label_contract_and_site_toggle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"manifest.json"
            path.write_text(json.dumps(dict(version=1,kind="cidr-label",extension_id="org.register",input_schema="cidr-label.csv.v1",output_fields=["network_label"],name="Register",site="dev",data="rules.csv")))
            data=path.with_name("rules.csv")
            data.write_text("cidr,label\n10.0.0.0/8,Internal\n10.0.0.0/24,Lab\nfd00::/8,IPv6\n")
            manifest, rows, digest=validate(path)
            self.assertEqual(NetworkLabels(rows).match("fd00::1"),"IPv6")
            self.assertEqual(NetworkLabels(rows).match("10.0.0.1"),"Lab")
            for bad in ("10.0.0.0/24,Conflict","invalid,Oops"):
                original=data.read_text()
                data.write_text(original+bad+"\n")
                with self.assertRaisesRegex(ValueError,"Line 5"):
                    validate(path)
                data.write_text(original)
            obj=NetworkLabelSet.objects.create(site=self.dev,name=manifest.name,entries=rows,digest=digest)
        url="/configure/?site=dev"
        self.assertContains(self.client.get(url+"&preview="+digest),"first 20 shown")
        fields=dict(digest=digest,previous="",action="enable")
        self.assertEqual(self.client.post(url,fields).status_code,302)
        self.assertContains(self.client.get("/geolocation/"),"Lab")
        self.assertEqual(self.client.post(url,fields).status_code,400)
        self.assertEqual(self.client.post(url,dict(digest=digest,previous=digest,action="disable")).status_code,302)
        self.assertNotContains(self.client.get("/geolocation/")," · Lab")
        Membership.objects.filter(user=self.user,site=self.dev).update(role="viewer")
        self.assertEqual(self.client.post(url,fields).status_code,403)
        self.assertEqual(Observation.objects.count(),4)


class BrowserJourney(StaticLiveServerTestCase):
    def test_dashboards_without_javascript(self):
        from playwright.sync_api import sync_playwright
        output = Path(os.environ["DASHBOARD_EVIDENCE"])
        output.mkdir(parents=True,exist_ok=True)
        fixture(self.client)
        results = []
        with sync_playwright() as api:
            browser = api.chromium.launch(executable_path=os.environ.get("DASHBOARD_CHROMIUM"))
            for width in (320,360,768,1280,1440):
                ctx = browser.new_context(viewport={"width":width,"height":900},java_script_enabled=False)
                ctx.add_cookies([dict(name=settings.SESSION_COOKIE_NAME,value=self.client.cookies[settings.SESSION_COOKIE_NAME].value,url=self.live_server_url)])
                tab = ctx.new_page()
                external = []
                tab.on("request",lambda req: external.append(req.url) if not req.url.startswith(self.live_server_url) else None)
                for slug, title in (("geolocation","IP Geolocation"),("operations","Operations"),("configure","Configure")):
                    res = tab.goto(self.live_server_url+"/"+slug+"/?site=dev")
                    self.assertEqual(res.status,200)
                    self.assertTrue(tab.get_by_role("heading",name=title,exact=True,level=1).is_visible())
                    logo = tab.locator(".brand-name img").bounding_box()
                    self.assertLessEqual(logo["width"], 32)
                    self.assertLessEqual(tab.locator(".brand-name").bounding_box()["height"], 46)
                    tab.keyboard.press("Tab")
                    self.assertEqual(tab.locator(":focus").inner_text(),"Skip to content")
                    tab.keyboard.press("Enter")
                    self.assertEqual(tab.locator(":focus").get_attribute("id"),"main")
                    overflow = tab.evaluate("document.documentElement.scrollWidth - innerWidth")
                    self.assertLessEqual(overflow,1,(width,slug,overflow))
                    tab.keyboard.press("Tab")
                    tab.screenshot(path=output/f"{slug}-{width}.png",full_page=True)
                    results.append(dict(width=width,screen=slug,overflow=overflow,javascript=False))
                if width < 768 and not tab.get_by_role("link", name="Coverage", exact=True).first.is_visible():
                    tab.get_by_text("Menu",exact=True).click()
                tab.get_by_role("link",name="Coverage",exact=True).click()
                tab.get_by_role("navigation",name="Coverage tools").get_by_role("link",name="IP Geolocation").click()
                tab.get_by_role("link",name="8.8.8.8",exact=True).click()
                tab.get_by_role("link",name="2 observations",exact=True).click()
                original = tab.locator("#events + p a")
                self.assertTrue(original.is_visible())
                original.click()
                self.assertTrue(tab.get_by_text("Transport peer",exact=True).is_visible())
                tab.go_back()
                self.assertTrue(tab.get_by_role("heading",name="Original observations").is_visible())
                self.assertEqual(external,[])
                ctx.close()
            browser.close()
        (output/"browser.json").write_text(json.dumps(results,indent=2))
