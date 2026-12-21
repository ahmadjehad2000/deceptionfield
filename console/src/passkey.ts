// WebAuthn in the console: base64url options from the manager in, a JSON-ready credential out.
// The sign-in pages carry the same steps in deceptionfield/static/rf/passkey.js.
type Json = Record<string, unknown>;

const toBytes = (value: string): ArrayBuffer => {
  const text = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4));
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out.buffer;
};

const toText = (buffer: ArrayBuffer): string => {
  let text = "";
  for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

/** Whether this browser can make a passkey here (it needs a secure context: HTTPS or localhost). */
export const passkeysAvailable = () => typeof window !== "undefined" && !!window.PublicKeyCredential && window.isSecureContext;

/** Ask the browser to use one of the account's passkeys with the manager's request options (a step-up). */
export async function getPasskey(options: Json): Promise<Json> {
  const o = structuredClone(options) as Json & { challenge: string; allowCredentials?: { id: string }[] };
  const publicKey = {
    ...o,
    challenge: toBytes(o.challenge),
    allowCredentials: (o.allowCredentials ?? []).map((c) => ({ ...c, id: toBytes(c.id) })),
  } as unknown as PublicKeyCredentialRequestOptions;
  const credential = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!credential) throw new Error("No passkey was used.");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: toText(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toText(response.clientDataJSON),
      authenticatorData: toText(response.authenticatorData),
      signature: toText(response.signature),
      ...(response.userHandle ? { userHandle: toText(response.userHandle) } : {}),
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  };
}

/** Ask the browser for a new passkey with the manager's creation options; returns the answer to send back. */
export async function createPasskey(options: Json): Promise<Json> {
  const o = structuredClone(options) as Json & { challenge: string; user: { id: string }; excludeCredentials?: { id: string }[] };
  const publicKey = {
    ...o,
    challenge: toBytes(o.challenge),
    user: { ...o.user, id: toBytes(o.user.id) },
    excludeCredentials: (o.excludeCredentials ?? []).map((c) => ({ ...c, id: toBytes(c.id) })),
  } as unknown as PublicKeyCredentialCreationOptions;
  const credential = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!credential) throw new Error("No passkey was made.");
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: toText(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toText(response.clientDataJSON),
      attestationObject: toText(response.attestationObject),
      transports: response.getTransports ? response.getTransports() : [],
    },
    clientExtensionResults: credential.getClientExtensionResults(),
  };
}
