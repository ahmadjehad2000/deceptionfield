"""Read exact source and native Elastic alert by ancestor; emit a bounded JSON receipt."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import ssl
from uuid import UUID

import httpx


def verify(client, args):
    origin = httpx.URL(args.origin)
    if (origin.scheme != "https" or not origin.host or origin.userinfo or origin.query or origin.fragment
            or origin.path not in ("", "/")):
        raise ValueError("Specify the installation-approved HTTPS origin")
    if not re.fullmatch(r"deceptionfield-observations-[a-z0-9-]{1,64}", args.index):
        raise ValueError("Expected a single concrete observation index")
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", args.sensor) or not re.fullmatch(r"[a-z0-9_-]{1,64}", args.space):
        raise ValueError("Expected a sensor name and Kibana space ID")
    event_id = str(UUID(args.event))
    rule_id = str(UUID(args.rule))
    key = f"{args.sensor}-{event_id}"
    alert_index = ".alerts-security.alerts-" + args.space

    def search(index, query):
        response = client.post(str(origin).rstrip("/") + "/" + index + "/_search", json=query)
        response.raise_for_status()
        result = response.json()
        if result["timed_out"] or result["_shards"]["failed"] or result["hits"]["total"] != {"relation":"eq","value":1}:
            raise ValueError("Expected exactly one result from a complete search")
        return result["hits"]["hits"][0]

    record = search(args.index, {"size":1, "_source":["sensor","site","event_id","id","soc_context.finding_ref"],
                                 "query":{"ids":{"values":[key]}}})
    source = record["_source"]
    if ((record["_index"],record["_id"],source.get("id"),source.get("event_id"),source.get("sensor"),source.get("site"))
            != (args.index,key,key,event_id,args.sensor,args.site) or not source.get("soc_context",{}).get("finding_ref")):
        raise ValueError("Source identity, site or finding mismatch")
    filters = [{"term":{field:value}} for field,value in (("kibana.alert.rule.rule_id",rule_id),
               ("kibana.alert.ancestors.index",args.index),("kibana.alert.ancestors.id",key))]
    hit = search(alert_index, {"size":1,"_source":["kibana.alert.rule.rule_id","kibana.alert.ancestors",
                 "kibana.alert.start"],"query":{"bool":{"filter":filters}}})
    alert = hit["_source"]
    if (alert.get("kibana.alert.rule.rule_id") != rule_id or not any(parent.get("type")=="event" and
            (parent.get("index"),parent.get("id"))==(args.index,key) for parent in alert["kibana.alert.ancestors"])):
        raise ValueError("Alert did not identify the exact originating document")
    return dict(site=args.site,sensor=args.sensor,event_id=event_id,finding=source["soc_context"]["finding_ref"],
                source_index=args.index,source_document=key,rule_id=rule_id,alert_index=hit["_index"],alert_id=hit["_id"],
                alert_start=alert["kibana.alert.start"],verified_at=datetime.now(timezone.utc).isoformat())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("origin","index","space","site","sensor","event","rule"):
        parser.add_argument("--"+name,required=True)
    parser.add_argument("--key-file",type=Path,required=True)
    parser.add_argument("--ca-file",type=Path)
    args = parser.parse_args()
    tls = ssl.create_default_context(cafile=args.ca_file)
    with httpx.Client(verify=tls,trust_env=False,follow_redirects=False,timeout=6,
                      headers={"Authorization":"ApiKey "+args.key_file.read_text().strip()}) as client:
        print(json.dumps(verify(client,args),sort_keys=True))
