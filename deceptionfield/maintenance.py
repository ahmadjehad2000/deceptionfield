from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
import sqlite3
from uuid import NAMESPACE_URL, uuid5

from django.db import connection, transaction
from django.db.models import Exists, OuterRef, Q, Subquery
from django.utils import timezone
from .models import CaseUpdate, Delivery, IntelApproval, JiraCase, Observation, RetentionReceipt, Revision, Sensor, Site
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
    from .upgrade_namespace import APP, import_namespace
    origin=import_namespace()
    rev,_=Revision.objects.get_or_create(sensor=sensor,digest=digest(source),defaults={
        "actor":"legacy import","manifest":{"site":site_name,"sensor":sensor_name,"placements":[],"listeners":[],
                                            "provenance":"LureNet-1.3","source_id":source,"import_uuid_namespace":origin or APP}})
    namespace=rev.manifest.get("import_uuid_namespace") or origin
    if namespace is None or namespace not in {APP,origin}:
        raise ValueError("Legacy import has no verified UUID namespace; restore its conversion receipt")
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
            row_key=f"{site_name}/{source}/{pk}"
            uid=uuid5(NAMESPACE_URL,f"{namespace}/{row_key}")
            if namespace!=APP:
                alternate=uuid5(NAMESPACE_URL,f"{APP}/{row_key}")
                if Observation.objects.filter(sensor=sensor,event_id=alternate).exists():
                    raise ValueError("Ambiguous historical import identity; reconcile the retained records")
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
def retain(site_name,days,execute):
    if days<1:
        raise ValueError("Retention must be at least one day")
    site=Site.objects.select_for_update().get(pk=site_name)
    cutoff=timezone.now()-timedelta(days=days)
    rows=Observation.objects.filter(sensor__site=site,ingested__lt=cutoff)
    total=rows.count()
    held = rows.filter(finding__evidencehold__until__gt=timezone.now())
    deliveries = Delivery.objects.filter(evidence_id=OuterRef("pk"))
    unresolved = deliveries.exclude(state__in=["acknowledged", "written"])
    searches = deliveries.filter(searchrequest__pk__isnull=False, searchrequest__completed__isnull=True)
    external_case = JiraCase.objects.filter(finding__evidence_id=OuterRef("pk"))
    exports = IntelApproval.objects.filter(finding__evidence_id=OuterRef('pk')).exclude(state__in=['rejected','verified'])
    pending = rows.filter(Exists(unresolved) | Exists(searches) | Exists(external_case) | Exists(exports))
    eligible = rows.exclude(pk__in=held.values("pk")).exclude(pk__in=pending.values("pk"))
    latest = CaseUpdate.objects.filter(finding=OuterRef("finding")).order_by("-pk").values("state")[:1]
    affected = eligible.filter(finding__isnull=False).annotate(case_state=Subquery(latest)).filter(
        Q(finding__disposition="open") | Q(case_state__in=["assigned","accepted","failed"]))
    summary = {"held_observations":held.count(), "protected_work_or_case":pending.count(),"eligible_observations":eligible.count(),
               "open_findings_affected":affected.count(),"open_finding_ids_first_100":list(affected.order_by("finding__pk").values_list("finding__pk",flat=True)[:100])}
    if execute:
        _, deleted = eligible.delete()
        with connection.cursor() as cur:
            cur.execute("SELECT current_user")
            database_role, = cur.fetchone()
        receipt = RetentionReceipt.objects.create(
            site=site, days=days, cutoff=cutoff, database_role=database_role,
            observations_deleted=deleted.get(Observation._meta.label, 0),
        )
        summary.update(receipt_id=receipt.pk, observations_deleted=receipt.observations_deleted)
    return {"site":site.pk,"ingested_before":cutoff.isoformat(),"matching_observations":total,"executed":execute,**summary}

