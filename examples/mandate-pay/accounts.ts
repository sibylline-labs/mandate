import {
  defineProvider,
  object,
  plain,
  raw,
  secrets,
  string,
  type AccountOf,
  type MutationContext,
  type QueryContext,
} from "apps";
import { createAgentCardPaymentAdapter, createPaymentMandateGate } from "@sibylline-labs/mandate-payments";

export const DEFAULT_RP_ID = "localhost";
export const DEFAULT_ORIGIN: string | null = null;
export const DEFAULT_BUYER_ID = "buyer-1";

export function isLocalHostname(hostname: string): boolean {
  const clean = hostname.trim().toLowerCase();
  return clean === "localhost" || clean.endsWith(".localhost") || clean === "127.0.0.1";
}

export function defaultOriginForRpId(rpId: string): string {
  const scheme = isLocalHostname(rpId) ? "http" : "https";
  return `${scheme}://${rpId}`;
}

export const crossmintProvider = defineProvider({
  name: "Crossmint",
  hosts: ["www.crossmint.com", "staging.crossmint.com"],
  auth: {
    credentials: secrets({
      label: "Crossmint Agent Cards & Checkouts",
      guide: `
        Connect a Crossmint project configured with Custom External JWT authentication (RS256).
        Your RS256 private JWK stays strictly server-side inside Executor to mint short-lived buyer JWTs.
      `,
      fields: object({
        environment: plain(
          string({
            title: "Environment",
            description: 'Crossmint environment: `"production"` or `"staging"`.',
          }).default("production"),
        ),
        clientApiKey: raw(
          string({
            minLength: 1,
            title: "Client API Key",
            description: "Publishable Crossmint client API key (`ck_production_...` or `ck_staging_...`).",
          }),
        ),
        serverApiKey: raw(
          string({
            title: "Server API Key (Optional)",
            description: "Optional Crossmint server API key (`sk_...`) for server-lane Agent Checkout calls.",
          }).optional(),
        ),
        jwtIssuer: plain(
          string({
            minLength: 1,
            title: "JWT Issuer (iss)",
            description: "Custom JWT `iss` claim registered in Crossmint Console.",
          }),
        ),
        jwtKid: plain(
          string({
            minLength: 1,
            title: "JWT Key ID (kid)",
            description: "Custom JWT `kid` header matching your public JWKS entry.",
          }),
        ),
        jwtPrivateJwk: raw(
          string({
            minLength: 2,
            title: "RS256 Private JWK (JSON)",
            description: "RS256 private JWK JSON used strictly server-side to mint buyer JWTs. Never leaves Executor.",
          }),
        ),
        origin: plain(
          string({
            title: "Origin Header Override (Optional)",
            description: "Optional Origin header sent to Crossmint. Defaults to the active Mandate origin.",
          }).optional(),
        ),
      }),
    }),
  },
});

export const agentcardProvider = defineProvider({
  name: "AgentCard",
  hosts: ["api.agentcard.sh"],
  auth: {
    oauth2Client: secrets({
      label: "AgentCard v2 OAuth2 Client",
      guide: `
        Connect your AgentCard v2 OAuth2 client credentials from the AgentCard dashboard.
        Executor exchanges \`client_id\` and \`client_secret\` server-side at \`/api/v2/oauth/token\`.
      `,
      fields: object({
        clientId: plain(
          string({
            minLength: 1,
            title: "Client ID",
            description: "AgentCard v2 OAuth2 `client_id`.",
          }),
        ),
        clientSecret: raw(
          string({
            minLength: 1,
            title: "Client Secret",
            description: "AgentCard v2 OAuth2 `client_secret` (`acs_...`).",
          }),
        ),
        userId: plain(
          string({
            minLength: 1,
            title: "Default User ID",
            description: "AgentCard cardholder/user ID (`usr_...` or `ch_...`) used when issuing virtual cards.",
          }),
        ),
      }),
    }),
  },
  async health({ account, fetch, signal }) {
    const adapter = createAgentCardPaymentAdapter({
      gate: createPaymentMandateGate(),
      clientId: account.fields.clientId,
      clientSecret: account.fields.clientSecret,
      defaultUserId: account.fields.userId,
      fetch: (input, init) => fetch(input, { ...init, signal }),
    });
    const res = await adapter.getApiInfo();
    if (!res.ok) {
      throw new Error(res.detail);
    }
    return {
      accountInfo: {
        externalId: res.info.organizationId,
        displayName: res.info.testMode ? "AgentCard Sandbox" : "AgentCard Live",
      },
    };
  },
});

export const mandateAuthorityProvider = defineProvider({
  name: "Mandate Authority",
  auth: {
    config: secrets({
      label: "Mandate Relying Party & Authority",
      guide: `
        Optional WebAuthn relying party and Tier 2 Mandate Authority overrides.
        Leave unlinked to accept Local Executor (\`localhost\` / \`*.localhost\`) and Hosted Executor Cloud (\`*.executor.website\`) origins automatically.
        Unlinked, the app accepts any passkey. Link this account and list your enrolled passkeys before you connect a live payment rail.
      `,
      fields: object({
        expectedRpId: plain(
          string({
            minLength: 1,
            title: "Expected RP ID",
            description: "WebAuthn relying party hostname (for example, `mandate-pay.myorg.executor.website` or `localhost`).",
          }),
        ),
        expectedOrigin: plain(
          string({
            title: "Expected Origin (Optional)",
            description: "Optional exact WebAuthn origin (defaults to `https://<Expected RP ID>`, or flexible port for `localhost`).",
          }).optional(),
        ),
        enrolledRootKeys: plain(
          string({
            title: "Enrolled Passkeys (JSON)",
            description:
              "JSON list of the P-256 public JWKs allowed to sign Mandates. While it is blank, every offline Mandate is refused.",
          }).optional(),
        ),
        authorityUrl: plain(
          string({
            title: "Authority URL (Optional)",
            description: "Optional online Mandate Authority URL.",
          }).optional(),
        ),
      }),
    }),
  },
});

export const mandatePayRequirements = {
  app: {
    accounts: {
      crossmint: crossmintProvider.many(),
      agentcard: agentcardProvider.many(),
      mandateAuthority: mandateAuthorityProvider.many(),
    },
  },
} as const;

export type MandatePayQueryContext = QueryContext<typeof mandatePayRequirements>;
export type MandatePayMutationContext = MutationContext<typeof mandatePayRequirements>;
export type CrossmintAccount = AccountOf<typeof crossmintProvider>;
export type AgentCardAccount = AccountOf<typeof agentcardProvider>;
export type MandateAuthorityAccount = AccountOf<typeof mandateAuthorityProvider>;
