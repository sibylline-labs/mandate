/**
 * The whole deployment: one Worker and one SQLite-backed Durable Object.
 *
 * `bun run keygen` writes the four secrets to `.env`, which Alchemy loads. A missing one
 * fails the plan before anything is uploaded. State is local (`.alchemy/`) and holds
 * the secrets in plain text: keep it as private as `.env`.
 */
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Alchemy from "alchemy";
import * as Config from "effect/Config";
import * as Effect from "effect/Effect";
import type { MandateAuthority } from "./src/authority.ts";

const secret = (name: string) => Config.Redacted(name);

export const Authority = Cloudflare.Worker("Authority", {
  main: "./src/worker.ts",
  compatibility: { date: "2026-11-01" },
  env: {
    AUTHORITY: Cloudflare.DurableObject<MandateAuthority>("MandateAuthority"),
    MANDATE_ORG_ID: Config.String("MANDATE_ORG_ID"),
    MANDATE_SIGNING_KEY: secret("MANDATE_SIGNING_KEY"),
    MANDATE_ADMIN_TOKEN: secret("MANDATE_ADMIN_TOKEN"),
    MANDATE_AGENT_TOKEN: secret("MANDATE_AGENT_TOKEN"),
  },
});

export type WorkerEnv = Cloudflare.InferEnv<typeof Authority>;

export default Alchemy.Stack(
  "MandateAuthority",
  { providers: Cloudflare.providers(), state: Alchemy.localState() },
  Effect.gen(function* () {
    const worker = yield* Authority;
    return { url: worker.url };
  }),
);
