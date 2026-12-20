# Signing in

People sign in to the console with a password and a second factor, or through the organization's single sign-on. API and MCP clients use [tokens](api.md#authentication).

## Second factor

Every local account has a second factor. There is no switch to turn this off.

- **Authenticator app.** Any app that supports TOTP (RFC 6238: 6 digits, 30 seconds, SHA-1). It works over plain HTTP too. A code is accepted one step either side of now, and each code is accepted only once.
- **Passkey.** A security key, or the passkey built into a phone or computer (WebAuthn). The browser allows passkeys only on HTTPS or on `localhost`. A passkey is tied to the host name the console is opened at: one made at `df.example.com` does not work at an IP address.
- **Recovery codes.** Ten single-use codes are shown once, when the first factor is set. Each one signs in once in place of the factor. **Your account** makes ten new ones; the old ones then stop working.

How it goes:

1. **First administrator.** The setup wizard adds an authenticator app to the first administrator as the account is created. The app's code must match before anything is created.
2. **Everyone else.** The first password sign-in leads to **Add a second factor** (`/login/enrol/`). Nothing else opens until it is done. Invited people do this at their first sign-in.
3. **Later sign-ins.** After the password comes `/login/verify/`: a code from the app, a recovery code, or the passkey.
4. **Single sign-on.** These accounts skip all of the above: the identity provider asks for its own second factor.
5. **API and MCP tokens** are not affected. They are scoped credentials of their own; creating one needs a signed-in session, so it needs the second factor too.

Ten wrong codes in a row lock the account's second step for 15 minutes. A right password does not lift the lock. The lockout is audited (`mfa.lockout`).

## Managing factors

- **Your account** (the username at the top right of the console) lists your factors. From there you can add an authenticator app or a passkey, remove one, and make new recovery codes. You cannot remove your last factor.
- **Settings, Sign-in** lists everyone with access, with how many factors each has. An MSSP admin can **Reset second factor** for a lost phone or key. This removes that person's factors and recovery codes and signs them out everywhere; their next sign-in sets a new factor. An admin cannot reset their own.
- **On the host**, `docker compose run --rm manager --config /config/manager.toml mfa-reset USERNAME` (or `deceptionfield --config manager.toml mfa-reset USERNAME` outside Docker) does the same, for the last administrator.

Every change is audited: `mfa.add`, `mfa.remove`, `mfa.recovery-codes`, `mfa.recovery-used`, `mfa.reset`.

## What is stored

- **Authenticator app:** its secret, encrypted under the manager's secret key (`secret_file`), and the last time step used. If `secret_file` changes, every authenticator app has to be reset.
- **Passkey:** its credential id, public key and signature counter. Attestation is not requested.
- **Recovery code:** only its SHA-256 digest.

## Upgrading from 0.2.3

Accounts made before 0.2.4 have no second factor. Each one is asked to add one at its next password sign-in, the administrator included. Sessions that were open before the upgrade are let in no further than that step.
