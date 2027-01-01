# Cloud tripwires

A cloud tripwire is a honey credential: an AWS access key, an Azure application or a GCP service account that has no permissions and that nothing legitimate uses. You plant it where an intruder looks for credentials (a repository, a CI variable, a laptop's `~/.aws/credentials`), and a cloud connector on the manager reads the provider's own log for any use of it. A use raises a finding with rule `cloud-key-used` (critical, ATT&CK T1552.001 and T1078.004) and an incident on the token's site.

Two things make it work, and they are set up separately:

- **A token** of kind `aws_key`, `azure_app` or `gcp_key`, created in the **Canary tokens** section of the client page (under **Cloud**) or with the [API](api.md#canary-tokens). It names the honey credential by its `match` (the access key id, the application id, the service-account email) and holds what to plant.
- **A connector**, added in **Settings, Cloud connectors** or as a `[cloud.<name>]` block in `manager.toml`. It holds read-only credentials for one client's provider account. The `cloud-worker` process polls it once a minute.

Connectors are polled by their own process, so a slow provider never delays alert delivery. Start it once the first connector is set: `docker compose --profile cloud up -d cloud-worker` (or `deceptionfield --config manager.toml cloud-worker`). Without it no connector is polled and every connector stays `new`. With no block configured it makes no outbound call.

Two more kinds are not used but **read**: a [bait secret and a bait bucket](#a-bait-secret-and-a-bait-bucket) on Google Cloud. They catch whoever already holds an account of yours and looks at what it can open, which a honey credential cannot.

The manager never creates, changes or disables anything at the provider. You create the honey principal yourself with the snippets below, and remediation stays with you.

## The honey secret is bait

A token stores the honey credential's secret (the AWS secret access key, an application's client secret, a service account's key file) and shows it to client admins in the console and the API. That is deliberate: it is the thing you plant, and it opens nothing, because the principal behind it has no permissions. It is labelled as bait wherever it is shown. Never give a token a credential that can do anything.

The connector's own credentials are the opposite case. They are read from the files the config names at each poll, sent only to the provider, and never stored in the database, logged, audited or returned by the API.

## AWS

### Create the honey key

A user with no policy at all, and one access key. CloudFormation:

```yaml
Resources:
  HoneyUser:
    Type: AWS::IAM::User
    Properties:
      UserName: svc-backup-legacy
  HoneyKey:
    Type: AWS::IAM::AccessKey
    Properties:
      UserName: !Ref HoneyUser
Outputs:
  AccessKeyId:
    Value: !Ref HoneyKey
  SecretAccessKey:
    Value: !GetAtt HoneyKey.SecretAccessKey
```

Or with the CLI:

```sh
aws iam create-user --user-name svc-backup-legacy
aws iam create-access-key --user-name svc-backup-legacy
```

Attach no policy and add the user to no group. Create the token with the key id as `match` and the secret as `secret`, then plant the lure the token shows.

### Give the connector a reader

The connector needs one action. Create a separate IAM user (or role credentials) with only this policy:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "cloudtrail:LookupEvents",
      "Resource": "*"
    }
  ]
}
```

```toml
[cloud.acme-aws]
type = "aws"
client = "acme"
access_key_id = "AKIAIOSFODNN7EXAMPLE"
secret_access_key_file = "secrets/acme-aws-reader"
regions = ["us-east-1", "eu-west-1"]
```

`secret_access_key_file` is relative to the manager config, like every `*_file`; in Settings it takes the secret itself, stored encrypted. List every region the account uses, and always `us-east-1`: the global services (IAM, the global STS endpoint) log there. Each poll makes one `LookupEvents` call per region and honey key (more when a result has several pages), signed with Signature Version 4; CloudTrail allows two such calls a second per region, so the connector waits half a second between calls to one region; keep the list to the regions that matter. A poll has 20 seconds. When the queries do not fit, the connector stays `ok` and the next poll goes on from the region and key it stopped at, so every pair is still read; it shows `failing` (`Poll time spent`) only when a poll got no further than the one before. When CloudTrail throttles it shows `failing` (`Provider unavailable`) and resumes the same way. `url` replaces `https://cloudtrail.<region>.amazonaws.com/` for a VPC endpoint; an endpoint serves one region, so a block with `url` and more than one region is `Config invalid`: write one block per region.

### What to expect

- CloudTrail's event history is on in every account; no trail needs creating. It records management events. A call the honey user is refused is still recorded for most services, and `sts:GetCallerIdentity`, the first thing most intruders run with a found key, always succeeds and is always recorded.
- **CloudTrail delivers events some minutes after the call**, typically 5 to 15. The finding appears on the first poll after the event does. To allow for that, every poll reads the last 15 minutes again; an event is counted once, by its CloudTrail event id.
- Two accounts are two attackers: where the log gives no address, each account has an incident of its own, and within a minute each is a hit of its own.
- A hit records the event name, the service, the region, the caller's address and user agent as CloudTrail wrote them, the error code if the call was refused, and who CloudTrail says called (`userIdentity`: its type, ARN, account, principal id and, for a role session, the role that issued it). That caller is the honey principal, so the client portal's read-only role does not see it, as it does not see the key id. Calls inside one minute fold into one hit, as URL token hits do.

## Azure

A token of kind `azure_app` names an app registration by its application (client) id; `tenant` and the bait client `secret` are optional and only make the lure complete. Create the bait with the CLI and grant it nothing:

```sh
az ad app create --display-name svc-backup-legacy
az ad sp create --id <application id>
az ad app credential reset --id <application id>
```

The connector is a second app registration with the application permission `AuditLog.Read.All` on Microsoft Graph (admin consent granted) and nothing else. Reading sign-in logs through Graph needs a Microsoft Entra ID P1 or P2 licence on the tenant.

```toml
[cloud.acme-entra]
type = "azure"
client = "acme"
tenant = "00000000-0000-0000-0000-000000000000"
client_id = "11111111-1111-1111-1111-111111111111"
client_secret_file = "secrets/acme-entra-reader"
```

The same connector reads sign-ins of honey users: see [Identity tripwires](identity-tripwires.md). Service-principal sign-ins are read from Graph's beta endpoint, the only one that lists them. `url` and `auth_url` replace `https://graph.microsoft.com` and `https://login.microsoftonline.com` for a national cloud.

## GCP

A token of kind `gcp_key` names a service account by its email. Create it with no role, and a key for the lure:

```sh
gcloud iam service-accounts create svc-backup-legacy --project <project>
gcloud iam service-accounts keys create bait.json --iam-account <the account's email>
```

The connector is another service account with `roles/logging.privateLogViewer` on the project, and its JSON key in a file. That role reads Data Access audit logs, where refused calls are written; `roles/logging.viewer` is enough only if you watch Admin Activity logs alone. Turn on Data Access audit logs for the services an intruder would try (at least Cloud Storage, IAM and Resource Manager), or a refused call leaves no entry to find.

```toml
[cloud.acme-gcp]
type = "gcp"
client = "acme"
project = "acme-prod-1"
service_account_file = "secrets/acme-gcp-reader.json"
```

**Without a key file.** Where policy forbids long-lived keys and the manager runs on Google Cloud (Compute Engine, GKE), use the machine's own service account instead:

```toml
[cloud.acme-gcp]
type = "gcp"
client = "acme"
project = "acme-prod-1"
identity = "metadata"
```

Give that service account `roles/logging.privateLogViewer` on the project, and the machine the `logging.read` or `cloud-platform` access scope. On Compose the cloud worker reaches the metadata server through the host. **This is the better choice**: a key file never ends and can be copied, this identity cannot leave the machine for longer than its token lives, which is about an hour. To change over, set `identity`, wait for a green poll, then delete the key at Google. Two things to know: it is the *manager's* identity, so anything else that account may do, a hole in the cloud worker could do too (give it that role and nothing else); and only an MSSP admin can set it, in Settings or `manager.toml`.

With a key file, the connector signs a ten-minute JWT with the key (RS256), trades it for a token with the `logging.read` scope, and lists entries whose `protoPayload.authenticationInfo.principalEmail` is a honey account.

### A reader that sees only the bait

`roles/logging.privateLogViewer` on a project opens all of its audit log. Whoever takes the reader's key reads along with everything your people do there. The bait's entries can go to a log bucket of their own, and the reader to that alone. A *log view* by itself is not enough: by Google's documentation its filter knows the log, the resource type and labels, and not the account or the secret that was asked for.

```sh
P=acme-prod-1
gcloud logging buckets create bait --location=global --retention-days=30 --project=$P
gcloud logging sinks create bait logging.googleapis.com/projects/$P/locations/global/buckets/bait --project=$P \
  --log-filter='logName:"cloudaudit.googleapis.com" AND (protoPayload.authenticationInfo.principalEmail="svc-backup-legacy@acme-prod-1.iam.gserviceaccount.com"
    OR protoPayload.resourceName:"secrets/db-admin-password" OR resource.labels.bucket_name="acme-old-exports")'
gcloud logging views add-iam-policy-binding _AllLogs --bucket=bait --location=global --project=$P \
  --member=serviceAccount:READER --role=roles/logging.privateLogViewer
```

Then tell the connector to read there:

```toml
log_view = "projects/acme-prod-1/locations/global/buckets/bait/views/_AllLogs"
```

- **Take the role on the project away only after a test**: read the bait yourself, and see the alert come.
- A sink passes on what arrives after it was made, and nothing older. **New bait needs a line in its filter**, or it stays silent: the test of each new bait shows that.
- A sink in the same project needs no further right. For one log project with several clients' buckets, give each connector its own `log_view`.
- *Not tried on a real project yet.* The commands follow Google's documentation of [sinks](https://docs.cloud.google.com/logging/docs/export/configure_export_v2) and [log views](https://docs.cloud.google.com/logging/docs/logs-views), which does not say outright which role opens Data Access entries in a bucket of your own. We give the one that opens them elsewhere, on this one view only. If it works with `roles/logging.viewAccessor`, use that.

## A bait secret and a bait bucket

From 0.2.5, on Google Cloud. An intruder with a stolen sign-in, or with a hole in one of your services, already has an account that works. They don't need your honey key: they list your secrets and buckets and read what looks useful. So give them something to read. Any call to a bait secret or bucket raises `cloud-bait-read` (critical, ATT&CK T1555.006 and T1530), and the evidence names **the account that made it**: that is the one to suspend.

1. **Turn the read logs on.** Google does not log reads until you do: in the Google Cloud console, *IAM & Admin, Audit Logs*, tick **Data Read** for *Secret Manager API* and *Google Cloud Storage*. They cost what logs cost; look at the volume of a busy bucket first. An account exempted there is not logged and cannot be seen.
2. **Create the token**: kind *Bait secret* with `project-id/secret-name`, or *Bait bucket* with its name. Choose names that somebody would try first (`db-admin-password`, `acme-old-exports`), and leave out any word like "test" or "honey".
3. **Create the bait** with the command under **What to plant**. The secret is given a password that exists nowhere else: tried on one of your decoys, it raises a second alert. Put a decoy document in the bucket.
4. **Who may read it without an alert**: up to 10 accounts, for a scanner that opens everything (Google's own Sensitive Data Protection, a backup). Their reads are kept as observations. Leave your own administrators out: an alert about yourself is explained in a minute, and someone using your account is what you want to hear about.
5. **Read it once yourself** and wait two minutes for the incident.

The connector is the one you have for service accounts, with the same role, for the same project. A secret of a project that no connector of the client reads is refused.

What you should know:

- **Only the exact name counts.** `db-admin-password-2` is another secret. Regional secrets count too.
- **Making the bait does not alert**: creating it, adding a version, changing its rights and putting objects in the bucket are its owner's work. Reading, listing and deleting do alert. A tool that refreshes its state (Terraform) reads what it manages: create the bait by hand, or name the tool's account as expected.
- **Listing all secrets of a project is not a hit**: Google's entry for that names the project, not the secret.
- **A refused read may come without its caller**: Google can leave the account out of the log. It alerts all the same.
- **A public bucket is never logged.** The command shown creates one that cannot be made public.
- This was tested against a stand-in for Google's log, not yet on Google Cloud. If your entries look different, tell us.

## Place the key on agents

Once you gave the token its secret (the AWS secret key, the Azure client secret, the Google key file), **What to plant** on its row offers **Place on agents**: every agent, some by name, or a group, and in which folder: public documents, or the shared folder (`shared_dir`) an agent was set up with. The file gets the name its owner would have given it (`aws-credentials`, `azure.env`, `svc-export.json`) in the documents folder, and *opening* it raises a finding on the agent, before anyone uses the key. Disabling the token takes the file away. A client viewer sees that the item exists, never its text.

## Connector settings and states

**Keep every connector in one place.** Add them in **Settings, Cloud connectors**. As soon as `manager.toml` holds one `[cloud.<name>]` block, only the blocks in the file run, and those saved in Settings, of every client, stop. Settings names the ones it hides, and install health reports it.

Every block has `type`, `client` (the client slug) and the provider's fields above. `enabled = false` switches a connector off without removing it. `allow_private` and `allow_http` are off by default and mean what they mean for a [destination profile](configuration.md): leave them off. The cloud worker reads a credential file at each poll, so a rotated credential is picked up within a minute; a connector changed in Settings is picked up at the next poll, and a block changed in `manager.toml` needs a `cloud-worker` restart.

**The cursor rule.** A connector's cursor is a watermark: everything before it has been read and recorded. A successful poll moves it to 15 minutes before that poll began, and nothing else moves it. So every poll reads the last 15 minutes again, to catch events the provider delivered late, and an event is counted once by its provider event id however often it is read. A failed poll leaves the cursor where it was. For AWS a round of queries (every region and key) may take several polls: the cursor moves when the round is complete, to 15 minutes before the round began. A fault in the connector itself is logged by the cloud worker, shows as `Provider answer malformed`, and stops neither the worker nor the other connectors.

A connector belongs to one client and only ever asks for, and counts, that client's active tokens. An event that names any other identifier is ignored and logged without the identifier. A connector's name never moves to another client: change `client` or `type` under the same name and it fails with `Config invalid` until you give it a new name.

The console's connectors panel and `GET /api/v1/clients/{slug}/connectors` show each connector's state, to the client's admins and the MSSP's admins and analysts:

| State | Meaning |
|---|---|
| `new` | Configured; not polled yet |
| `ok` | The last poll read the log |
| `failing` | The last poll failed; `reason` says how. Nothing is lost: the next poll reads the same window again, and events already counted are not counted twice |
| `disabled` | Removed from the config, switched off, or its client is archived |

| Reason | What to check |
|---|---|
| `Config invalid` | The block does not validate, or its `client` or `type` changed. The cloud worker's log names the field |
| `Credentials unreadable` | The credential file is missing, empty or not a key; with `identity = "metadata"`, this is no Google Cloud machine or it has no service account |
| `Destination address refused` | The provider address resolves to an address the outbound guard refuses |
| `Access refused` | The provider refused the credentials or they lack the permission above |
| `Provider unavailable` | A timeout, a 429 or a 5xx; it will be tried again in a minute |
| `Request rejected` | The provider refused the request itself |
| `Provider answer malformed` | The answer was not what the provider documents |
| `Poll time spent` | The poll ran past its 20 seconds |

The reason is always one of these sentences, never the provider's own text. A connector that stays `failing` for more than seven days starts again from seven days back.

The client's coverage map gains a `cloud` surface when its profile names a cloud or it has a cloud token: `protected` with an active token whose connector is `ok`, `degraded` when there are tokens but no working connector for any of them, `unprotected` with none.

## Check a new connector

The readers follow the providers' public documentation of their log formats as of late 2026. Try a new connector with a harmless call from the honey credential (`aws sts get-caller-identity`) and wait for the finding before relying on it.
