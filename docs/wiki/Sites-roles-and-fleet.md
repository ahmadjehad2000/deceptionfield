# Sites, roles and fleet

A user can hold a different membership at each site. Select **Site → Switch** before making a change. The table gives representative permissions; sensitive operations also check the object, its current revision and the action being requested.

| Site role | Typical workflow |
|---|---|
| Viewer | Inspect in-scope records and coverage |
| Analyst | Investigate, accept and disposition cases, record the next action and manage case holds |
| Engineer | Preview and apply permitted changes to an existing active deployment within the engineer’s scope |
| Operator | Administer site deployments, enrollment, commissioning, destination revisions and operational controls |

## Local accounts and organization login

Create a local account on the trusted manager with `deceptionfield --config manager.toml user USERNAME SITE ROLE`. This command **creates a new account**. It prompts for a password and creates its initial site membership. Repeating it for an existing username is not a membership editor. Restrict manager shell access separately from console roles.

For OIDC, configure the manager’s `[organization]` with the exact HTTPS issuer, callback `redirect_uri`, client ID and a protected client-secret file. In `[organization.subjects]`, map the provider’s stable subject to an active local username with a site membership. Register the exact callback path `/organization/callback/` at the identity provider. The client requests the OpenID scope and S256 PKCE. Enforce the site’s MFA policy at its identity provider and test sign-in in a separate session before relying on it. [OIDC implementation](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/deceptionfield/organization.py)

## Enroll and change a sensor

```sh
umask 077
deceptionfield --config manager.toml enroll build-02 north --out build-02.bootstrap
deceptionfield --config manager.toml status build-02
```

Transfer the bootstrap through an approved channel to the sensor’s private `credential_file`. Configure a verified HTTPS manager, CA file and writable private spool, then run `deceptionfield --config sensor.toml sensor` on the sensor host. Bootstrap is single-use and expires after 15 minutes. The sensor must be able to update its credential file. Use `rotate SENSOR --out NEW_FILE` on the manager for replacement bootstrap. Revoke a lost identity with `revoke SENSOR`; independently withdraw any affected exposure.

For a change, select **Deception → Deployments**. Preview and apply within the intended site. Check **Fleet** for actual application, report freshness and old or mismatched revisions. Start a staged rollout with a small authorized group; the CLI `stage GROUP FILE` changes every matching active group member in the manifest’s site. Confirm the target set before using it. Inspect each sensor before expanding. Offline sensors may converge later.

For planned retirement, withdraw ingress, request retirement, retain the last revision and pending spool, then reconcile the sensor report. Remove only owned breadcrumbs and synthetic content. Revoke the identity when remaining delivery and retirement receipts have been accounted for. Use the local guard stop for immediate withdrawal without manager connectivity.

For a reviewed group rollout, run `deceptionfield --config manager.toml stage pilot manifest.yaml --preview`. Review the site, target sensors, generations and current revisions. Supply the returned digest with `stage pilot manifest.yaml --expect-plan SHA256`. A changed target group, generation or manifest invalidates the approval. The command prints requested revisions after the group transaction commits. Confirm application and health in Fleet before approving the next group.

[Sensor example](https://github.com/ahmadjehad2000/deceptionfield/blob/HEAD/examples/sensor.toml) · [Emergency stop and troubleshooting](https://github.com/ahmadjehad2000/deceptionfield/wiki/Emergency-stop-and-troubleshooting)
