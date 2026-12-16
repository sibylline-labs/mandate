/**
 * Writes `.env` with a fresh org id, ES256 signing key and two bearer tokens. Refuses to
 * overwrite an existing file: replacing the key or org id strands every handle and stamp
 * already issued. Prints no secret.
 */
import { existsSync, writeFileSync } from "node:fs";
import { base64UrlEncode, exportPrivateJwk, generateMandateHandleSecret, generateP256KeyPair, generateUlid, utf8Encode } from "@sibylline-labs/mandate";

const path = process.argv[2] ?? ".env";
if (existsSync(path)) {
  console.error(`${path} exists; move it aside to generate new keys.`);
  process.exit(1);
}

const pair = await generateP256KeyPair();
const signingKey = base64UrlEncode(utf8Encode(JSON.stringify(await exportPrivateJwk(pair.privateKey))));
const orgId = `org_${generateUlid()}`;
writeFileSync(
  path,
  [
    `MANDATE_ORG_ID=${orgId}`,
    `MANDATE_SIGNING_KEY=${signingKey}`,
    `MANDATE_ADMIN_TOKEN=${generateMandateHandleSecret()}`,
    `MANDATE_AGENT_TOKEN=${generateMandateHandleSecret()}`,
    "",
  ].join("\n"),
  { mode: 0o600 },
);
console.log(`Wrote ${path} for ${orgId}.`);
