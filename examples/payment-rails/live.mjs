/**
 * Live-mode runner for `examples/payment-rails` (`npm run start:live`).
 * Reads real Crossmint staging/production and/or AgentCard credentials from env,
 * executes one bounded Mandate draw, and cascade-revokes created test resources.
 */

import { exportPublicJwk, generateP256KeyPair, rootRequestDigest } from "@sibylline-labs/mandate";
import { createSoftAuthenticator } from "@sibylline-labs/mandate/testing";
import {
  buildPaymentScope,
  createAgentCardPaymentAdapter,
  createCrossmintPaymentAdapter,
  createPaymentMandateGate,
  createRs256JwtAuthProvider,
  generateRs256KeyPair,
} from "@sibylline-labs/mandate-payments";

const RP_ID = "payments.example";
const WEBAUTHN_ORIGIN = `https://${RP_ID}`;
const PROXY_ORIGIN = "https://pay-proxy.example";
const now = () => Math.floor(Date.now() / 1000);

export async function runLiveMode() {
  const crossmintKey = process.env.CROSSMINT_API_KEY;
  const paymentMethodId = process.env.CROSSMINT_PAYMENT_METHOD_ID;
  const agentCardToken = process.env.AGENTCARD_API_KEY;
  if (!crossmintKey && !agentCardToken) {
    console.error("Live mode requires CROSSMINT_API_KEY (+ CROSSMINT_PAYMENT_METHOD_ID) and/or AGENTCARD_API_KEY.");
    console.error("Run `npm start` for zero-account mock dry-run, or see README.md for live setup.");
    process.exit(1);
  }

  const passkey = await createSoftAuthenticator({ rpId: RP_ID, origin: WEBAUTHN_ORIGIN });
  const rootKp = await generateP256KeyPair();
  const rootScope = buildPaymentScope({ maxCents: 1500, currency: ["GBP", "USD"] });
  const issuedAt = now();
  const rootProof = await passkey.signRootProof({
    request_id: "01J00000000000000000000991",
    principal: { _tag: "member", member_id: "mem_01J00000000000000000000001" },
    scopes: [rootScope],
    iat: issuedAt,
    exp: issuedAt + 1800,
    max_depth: 1,
    max_uses: 4,
    cnf: { jwk: await exportPublicJwk(rootKp.publicKey) },
  });
  const gate = createPaymentMandateGate({
    offline: { expectedRpId: RP_ID, expectedOrigin: WEBAUTHN_ORIGIN },
    expectedRequestOrigin: PROXY_ORIGIN,
  });

  if (crossmintKey && paymentMethodId) {
    const rsa = await generateRs256KeyPair();
    const jwtProvider = createRs256JwtAuthProvider({
      issuer: process.env.CROSSMINT_JWT_ISSUER ?? "https://auth.example.com/mandate",
      kid: process.env.CROSSMINT_JWT_KID ?? "mandate-demo-1",
      privateKey: rsa.privateKey,
      publicKey: rsa.publicKey,
      subject: process.env.CROSSMINT_USER_SUB ?? "buyer-demo-1",
    });
    const crossmint = createCrossmintPaymentAdapter({
      gate,
      apiKey: crossmintKey,
      environment: process.env.CROSSMINT_ENV === "production" ? "production" : "staging",
      origin: process.env.CROSSMINT_ORIGIN ?? "http://localhost:3000",
      getUserJwt: () => (process.env.CROSSMINT_USER_JWT ? process.env.CROSSMINT_USER_JWT : jwtProvider.getUserJwt()),
    });
    const created = await crossmint.createOrderIntent({
      credential: { kind: "offline", proof: rootProof },
      paymentMethodId,
      amountCents: 1500,
      currency: "USD",
      summary: "Live Mandate dry-run order intent",
    });
    console.log(
      "Crossmint live createOrderIntent:",
      created.ok ? created.intent.orderIntentId : `${created.code}: ${created.detail}`,
    );
  }

  if (agentCardToken) {
    const agentCard = createAgentCardPaymentAdapter({ gate, accessToken: agentCardToken });
    const issued = await agentCard.issueCard({
      credential: { kind: "offline", proof: rootProof },
      amountCents: 500,
      currency: "USD",
      idempotencyKey: `live-demo-${Date.now()}`,
    });
    console.log(
      "AgentCard live issueCard:",
      issued.ok ? `${issued.card.id} (last4=${issued.card.last4})` : `${issued.code}: ${issued.detail}`,
    );
  }

  const revoked = await gate.revokeRoot(await rootRequestDigest(rootProof.root.request));
  console.log("Cascade cleanup complete:", revoked.resources);
}
