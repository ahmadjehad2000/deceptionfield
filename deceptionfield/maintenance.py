from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
import sqlite3
from uuid import NAMESPACE_URL, uuid5

from django.db import transaction
from django.utils import timezone
from . import audit
from .incidents import lock_incidents, prune
from .models import Finding, Incident, Observation, Revision, Sensor, Site
from .services import digest, retained_count


@transaction.atomic
def legacy_import(path,site_name,source):
    """Import only the documented threat_events subset from an offline SQLite copy."""
    uri=path.resolve(strict=True).as_uri()+"?mode=ro&immutable=1"
    site=Site.objects.select_for_update().get(pk=site_name)
    imported=skipped=duplicates=0
    sensor_name="legacy-"+digest(site_name+"/"+source)[:24]
    sensor,_=Sensor.objects.get_or_create(name=sensor_name,site=site,defaults={"retired":True,
                                            "credential":"!"+sensor_name,"group":"legacy"})
    rev,_=Revision.objects.get_or_create(sensor=sensor,digest=digest(source),defaults={
        "actor":"legacy import","manifest":{"site":site_name,"sensor":sensor_name,"placements":[],"listeners":[],
                                            "provenance":"LureNet-1.3","source_id":source}})
    db=sqlite3.connect(uri,uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        table=db.execute("SELECT type FROM sqlite_master WHERE name='threat_events'").fetchone()
        if not table or table[0]!="table":
            raise ValueError("Unsupported predecessor database")
        rows=db.execute("SELECT id,timestamp,source_ip,protocol,method FROM threat_events ORDER BY id")
        for pk,stamp,peer,protocol,method in rows:
            try:
                observed=datetime.fromisoformat(stamp)
                if not observed.tzinfo:
                    observed=observed.replace(tzinfo=UTC)
                peer=str(ip_address(peer))
            except (ValueError,TypeError):
                skipped+=1
                continue
            action=method if method in ("GET","HEAD","POST","PUT","DELETE","OPTIONS","PATCH") else "legacy event"
            listener=protocol.lower() if isinstance(protocol,str) and protocol.lower() in ("http","https","tcp","ssh") else "legacy"
            uid=uuid5(NAMESPACE_URL,f"deceptionfield/{site_name}/{source}/{pk}")
            _,new=Observation.objects.get_or_create(sensor=sensor,event_id=uid,defaults={"revision":rev,"observed":observed,
                "peer":peer,"listener":listener,"action":action,"outcome":"unknown","provenance":"LureNet-1.3"})
            imported+=int(new)
            duplicates+=int(not new)
    finally:
        db.close()
    if retained_count(site)>site.quota:
        raise ValueError("Import exceeds site quota")
    return {"imported":imported,"duplicates":duplicates,"invalid":skipped,
            "omitted":"Headers, payload, paths, user agents, identities, scoring, profiles and sessions"}


@transaction.atomic
def retain(site_name,days,execute,actor="system"):
    """Delete a site's observations ingested more than `days` ago, with their findings and the incidents left
    empty; or with `execute` False, count them. A purge is audited as `retention.purge` (OPS-134)."""
    if days<1:
        raise ValueError("Retention must be at least one day")
    if days>36500:  # A hundred years; more overflows the date (OPS-021).
        raise ValueError("Retention is at most 36500 days")
    site=Site.objects.select_for_update().filter(pk=site_name).first()
    if site is None:
        raise ValueError(f"Unknown site: {site_name}")
    cutoff=timezone.now()-timedelta(days=days)
    rows=Observation.objects.filter(sensor__site=site,ingested__lt=cutoff)
    total=rows.count()
    if execute:
        # Findings go with their observations; their incidents are pruned under the same site lock. The incidents
        # are locked before any finding is deleted: site, incident, finding, the order incidents.act also takes.
        affected=set(Finding.objects.filter(evidence__in=rows).values_list("incident_id",flat=True))
        lock_incidents(site,affected)
        rows.delete()
        prune(site,affected)
        removed=len(affected)-Incident.objects.filter(pk__in=affected).count()
        audit.record(actor,"retention.purge",client=site.client,target_type="site",target_id=site.pk,
                     detail={"ingested_before":cutoff.isoformat(),"observations":total,"incidents_removed":removed})
    return {"site":site.pk,"ingested_before":cutoff.isoformat(),"matching_observations":total,"executed":execute}

