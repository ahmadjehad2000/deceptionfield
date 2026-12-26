# Signing in

People sign in to the console with a password and a second factor, or through the organization's single sign-on. API and MCP clients use [tokens](api.md#authentication).

## Second factor

Every local account has a second factor. There is no switch to turn this off.

- **Authenticator app.** Any app that supports TOTP (RFC 6238: 6 digits, 30 seconds, SHA-1). It works over plain HTTP too. A code is accepted one step either side of now, and each code is accepted only once.
- **Passkey.** A security key, or the passkey built into a phone or computer (WebAuthn). The browser allows passkeys only on HTTPS or on `localhost`. A passkey is tied to the host name the console is opened at: one made at `df.example.com` does not work at an IP address.
- **Recovery codes.** Ten single-use codes are shown once, when the first factor is set. Each one signs in once in place of the factor. **Your settings, Security** makes ten new ones; the old ones then stop working.

How it goes:

1. **First administrator.** The setup wizard adds an authenticator app to the first administrator as the account is created. The app's code must match before anything is created.
2. **Everyone else.** The first password sign-in leads to **Add a second factor** (`/login/enrol/`). Nothing else opens until it is done. Invited people do this at their first sign-in.
3. **Later sign-ins.** After the password comes `/login/verify/`: a code from the app, a recovery code, or the passkey.
4. **Single sign-on.** These accounts skip all of the above: the identity provider asks for its own second factor.
5. **API and MCP tokens** are not affected. They are scoped credentials of their own; creating one needs a signed-in session with a [recent second factor](#what-needs-a-recent-second-factor). That holds for a feed token too.

Ten wrong codes in a row lock the account's second step for 15 minutes. A right password does not lift the lock. The lockout is audited (`mfa.lockout`).

Password guessing is slowed the same way. Ten wrong passwords for one user name from one address in 15 minutes lock that name from that address; thirty from one address, whatever the names, lock the address. Either lasts 15 minutes, and a right password is refused meanwhile. The account itself is never locked, so nobody can keep a person out from elsewhere. Behind the bundled proxy, the address is the one the proxy saw. The lockout is audited (`signin.lockout`).

## Changing a password

- **Your own:** **Your settings, Security**, **Password**. It asks for the current password and the new one twice (12 to 128 characters), and for your second factor when you gave it more than 15 minutes ago. Your other sessions end at once; API tokens keep working.
- **Someone else's, or one you forgot:** on the manager's host, `docker compose run --rm manager --config /config/manager.toml passwd USERNAME` (or `deceptionfield --config manager.toml passwd USERNAME` outside Docker). It asks for the new password twice, or takes it from `DF_NEW_PASSWORD`, and ends every session of the account. The second factor stays; `mfa-reset` clears that.
- **Single sign-on accounts** have no password here: change it at the identity provider.

Both are audited (`user.password`). Wrong current passwords count toward the lockout above.

## Managing factors

- **Your settings, Security** (from your username at the top right of the console) lists your factors. From there you can add an authenticator app or a passkey, remove one, and make new recovery codes. Each of these asks for your second factor when you gave it more than 15 minutes ago: a session somebody else got hold of must not give itself one. Only the first factor of an account that has none needs no other. You cannot remove your last factor.
- **Your settings, Devices** lists where you are signed in and signs out one or all the others (audited as `user.session.end`). For this each sign-in keeps the browser's name for itself and its address until it ends, or 30 days after its last use. Only you see them.
- **Settings, Sign-in** lists everyone with access, with how many factors each has. An MSSP admin can **Reset second factor** for a lost phone or key. This removes that person's factors and recovery codes and signs them out everywhere; their next sign-in sets a new factor. An admin cannot reset their own.
- **On the host**, `docker compose run --rm manager --config /config/manager.toml mfa-reset USERNAME` (or `deceptionfield --config manager.toml mfa-reset USERNAME` outside Docker) does the same, for the last administrator.

Every change is audited: `mfa.add`, `mfa.remove`, `mfa.recovery-codes`, `mfa.recovery-used`, `mfa.reset`, `mfa.step-up`.

## What needs a recent second factor

A session can be stolen after its second factor was given. So whatever gives lasting access, or decides where data goes, needs a console session whose second factor was given in the last 15 minutes:

- a change to the install settings (Settings: saving or resetting a key or a section), and answering another admin's [request](approvals.md);
- adding or removing a second factor, making new recovery codes, resetting somebody else's factors, and changing your password;
- making an API token or a feed token, and inviting a **client admin** (a client viewer can be invited without, also by a script);
- turning an MSSP admin's account off or on.

Past the 15 minutes, the console asks for a code or a passkey once and then saves. Wrong codes count toward the same lockout as at sign-in.

- An API token can do none of these (403 `step_up_required`). It can read the settings.
- A single sign-on session past 15 minutes is asked to sign in again: the identity provider asks for its own factor.
- Over the API, a session renews the 15 minutes with `POST /api/v1/me/mfa/step-up` and `{"code": "..."}`, or `POST /api/v1/me/mfa/step-up/options` and then `{"credential": ...}` for a passkey.

## What is stored

- **Authenticator app:** its secret, encrypted under the manager's secret key (`secret_file`), and the last time step used. If `secret_file` changes, every authenticator app has to be reset.
- **Passkey:** its credential id, public key and signature counter. Attestation is not requested.
- **Recovery code:** only its SHA-256 digest.

## Upgrading from 0.2.3

Accounts made before 0.2.4 have no second factor. Each one is asked to add one at its next password sign-in, the administrator included. Sessions that were open before the upgrade are let in no further than that step.
