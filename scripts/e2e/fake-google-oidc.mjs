// Disposable E2E only: preloaded into the development Hub so that its server-side calls to Google
// (discovery, token and JWKS) are answered in-process. No request reaches Google.
import { createHash, generateKeyPairSync, sign } from "node:crypto";

const ISSUER = "https://accounts.google.com";
const DISCOVERY = `${ISSUER}/.well-known/openid-configuration`;
const TOKEN = "https://oauth2.googleapis.com/token";
const JWKS = "https://www.googleapis.com/oauth2/v3/certs";

export function createFakeGoogleFetch(realFetch, env = process.env) {
  const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const kid = "virki-e2e-fake-google";
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const spentCodes = new Set();

  return async function fakeGoogleFetch(input, init) {
    const url = String(input instanceof Request ? input.url : input);
    if (url === DISCOVERY) {
      return Response.json({
        issuer: ISSUER,
        authorization_endpoint: `${ISSUER}/o/oauth2/v2/auth`,
        token_endpoint: TOKEN,
        jwks_uri: JWKS,
        response_types_supported: ["code"],
        subject_types_supported: ["public"],
        scopes_supported: ["openid", "email"],
        code_challenge_methods_supported: ["S256"],
        id_token_signing_alg_values_supported: ["RS256"],
        token_endpoint_auth_methods_supported: ["client_secret_post"]
      });
    }
    if (url === JWKS) {
      return Response.json({ keys: [{ ...publicKey.export({ format: "jwk" }), kid, alg: "RS256", use: "sig" }] });
    }
    if (url === TOKEN) {
      // The browser test plays the consent screen: the code carries the identity it "chose".
      const form = new URLSearchParams(String(init?.body ?? ""));
      const code = form.get("code") ?? "";
      const grant = JSON.parse(Buffer.from(code, "base64url").toString("utf8"));
      const challenge = createHash("sha256").update(form.get("code_verifier") ?? "", "ascii").digest("base64url");
      if (spentCodes.has(code) || form.get("grant_type") !== "authorization_code" ||
          form.get("client_id") !== env.VIRKI_GOOGLE_OIDC_CLIENT_ID ||
          form.get("client_secret") !== env.VIRKI_GOOGLE_OIDC_CLIENT_SECRET ||
          form.get("redirect_uri") !== grant.redirectUri || challenge !== grant.codeChallenge) {
        return Response.json({ error: "invalid_grant" }, { status: 400 });
      }
      spentCodes.add(code);
      const now = Math.floor(Date.now() / 1_000);
      const body = `${encode({ alg: "RS256", kid })}.${encode({
        iss: ISSUER, aud: env.VIRKI_GOOGLE_OIDC_CLIENT_ID, sub: grant.subject, nonce: grant.nonce,
        email: grant.email, email_verified: grant.emailVerified, iat: now, exp: now + 300
      })}`;
      return Response.json({ id_token: `${body}.${sign("RSA-SHA256", Buffer.from(body), privateKey).toString("base64url")}` });
    }
    return realFetch(input, init);
  };
}

if (process.env.VIRKI_E2E_FAKE_GOOGLE === "required") {
  if (process.env.NODE_ENV === "production") throw new Error("The fake Google provider is for disposable development E2E only.");
  globalThis.fetch = createFakeGoogleFetch(globalThis.fetch);
}
