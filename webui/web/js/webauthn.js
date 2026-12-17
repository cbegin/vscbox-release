// The two passkey ceremonies. The server does every check (package auth); this
// only moves bytes between the server and the browser's WebAuthn API, as
// base64url.
const b64 = {
  enc(buf) {
    const b = new Uint8Array(buf); let s = '';
    for (const c of b) s += String.fromCharCode(c);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  },
  dec(str) {
    const s = atob(str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4));
    return Uint8Array.from(s, (c) => c.charCodeAt(0));
  },
};

export const supported = () => !!(window.PublicKeyCredential && navigator.credentials);

// create makes a passkey. attestation "none": which authenticator made the key
// buys nothing on a single-user machine. userVerification "required": Touch ID
// or a PIN, not a tap. The public key comes from getPublicKey(), as DER, so the
// server parses no CBOR.
export async function create(ch) {
  const cred = await navigator.credentials.create({ publicKey: {
    challenge: b64.dec(ch.challenge),
    rp: { id: ch.rpId, name: 'VSCBox console' },
    user: { id: b64.dec(ch.userId), name: ch.userName, displayName: 'VSCBox console' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    excludeCredentials: (ch.credentialIds || []).map((id) => ({ type: 'public-key', id: b64.dec(id) })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
    attestation: 'none',
    timeout: 120000,
  } });
  const r = cred.response;
  if (typeof r.getPublicKey !== 'function' || !r.getPublicKey()) {
    throw new Error('This browser does not give the passkey\'s public key to the page (getPublicKey). Use a current Safari or Chrome.');
  }
  return {
    challengeId: ch.challengeId,
    credentialId: b64.enc(cred.rawId),
    clientDataJSON: b64.enc(r.clientDataJSON),
    authenticatorData: b64.enc(r.getAuthenticatorData()),
    publicKey: b64.enc(r.getPublicKey()),
    alg: r.getPublicKeyAlgorithm(),
  };
}

// get signs a challenge with an enrolled passkey: a sign-in, or a step-up
// for one change.
export async function get(ch) {
  const cred = await navigator.credentials.get({ publicKey: {
    challenge: b64.dec(ch.challenge),
    rpId: ch.rpId,
    allowCredentials: (ch.credentialIds || []).map((id) => ({ type: 'public-key', id: b64.dec(id) })),
    userVerification: 'required',
    timeout: 120000,
  } });
  const r = cred.response;
  return {
    challengeId: ch.challengeId,
    credentialId: b64.enc(cred.rawId),
    clientDataJSON: b64.enc(r.clientDataJSON),
    authenticatorData: b64.enc(r.authenticatorData),
    signature: b64.enc(r.signature),
  };
}
