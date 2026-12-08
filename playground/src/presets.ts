/**
 * Built-in scope presets demonstrating all six `narrows()` lattice dimensions
 * (`int`, `timestamp`, `set`, `level`, `enum`, and `ref` / role scopes)
 * led by the Agent Browser & Fintech API HTTP PoP scenario.
 */

export interface PlaygroundPreset {
  readonly id: string;
  readonly label: string;
  readonly latticeBadge: string;
  readonly rootScopes: ReadonlyArray<string>;
  readonly narrowedChildScopes: ReadonlyArray<string>;
  readonly widenedChildScopes: ReadonlyArray<string>;
  readonly probeScope: string;
  readonly edgeUrl: string;
  readonly edgeAltPathUrl: string;
  readonly maxDepth: number;
  readonly maxUses: number;
  readonly ttlSeconds: number;
}

export const PLAYGROUND_PRESETS: ReadonlyArray<PlaygroundPreset> = [
  {
    id: "agent-browser-fintech",
    label: "Agent Browser & Fintech API (HTTP PoP + Browser)",
    latticeBadge: "url: prefix + set + level",
    rootScopes: [
      "mandate:http:request?methods=DELETE,GET,POST&target=url:api.bank.example/v1",
      "mandate:browser:act?ops=write&origin=app.bank.example",
    ],
    narrowedChildScopes: [
      "mandate:http:request?methods=GET&target=url:api.bank.example/v1/accounts",
      "mandate:browser:act?ops=read&origin=app.bank.example",
    ],
    widenedChildScopes: [
      "mandate:http:request?methods=DELETE,GET,POST,PUT&target=url:api.bank.example",
    ],
    probeScope: "mandate:http:request?methods=GET&target=url:api.bank.example/v1/accounts/acct_42",
    edgeUrl: "https://api.bank.example/v1/accounts/acct_42?limit=10",
    edgeAltPathUrl: "https://api.bank.example/v1/transfers",
    maxDepth: 2,
    maxUses: 10,
    ttlSeconds: 1800,
  },
  {
    id: "refund-cap",
    label: "Refund Agent (int + ref)",
    latticeBadge: "int <= & github: prefix",
    rootScopes: ["mandate:tool:call?max_amount=5000&resource=github:acme/payments&tool=refund"],
    narrowedChildScopes: ["mandate:tool:call?max_amount=1500&resource=github:acme/payments/issues/42&tool=refund"],
    widenedChildScopes: ["mandate:tool:call?max_amount=9000&resource=github:acme/payments&tool=refund"],
    probeScope: "mandate:tool:call?max_amount=1200&resource=github:acme/payments/issues/42&tool=refund",
    edgeUrl: "https://api.bank.example/v1/accounts/acct_42?limit=10",
    edgeAltPathUrl: "https://api.bank.example/v1/transfers",
    maxDepth: 2,
    maxUses: 5,
    ttlSeconds: 3600,
  },
  {
    id: "http-methods",
    label: "HTTP Gateway (set + url:)",
    latticeBadge: "set subset & url: prefix",
    rootScopes: ["mandate:http:request?methods=DELETE,GET,POST&target=url:api.example.com"],
    narrowedChildScopes: ["mandate:http:request?methods=GET,POST&target=url:api.example.com/v1/orders"],
    widenedChildScopes: ["mandate:http:request?methods=DELETE,GET,POST,PUT&target=url:api.example.com"],
    probeScope: "mandate:http:request?methods=GET&target=url:api.example.com/v1/orders/99",
    edgeUrl: "https://api.example.com/v1/orders/99?expand=items",
    edgeAltPathUrl: "https://api.example.com/v1/admin/tokens",
    maxDepth: 2,
    maxUses: 10,
    ttlSeconds: 3600,
  },
  {
    id: "file-sandbox",
    label: "File Sandbox (int + path:)",
    latticeBadge: "int <= & path: prefix",
    rootScopes: ["mandate:file:write?max_bytes=1048576&path=path:src"],
    narrowedChildScopes: ["mandate:file:write?max_bytes=32768&path=path:src/components"],
    widenedChildScopes: ["mandate:file:write?max_bytes=2097152&path=path:etc"],
    probeScope: "mandate:file:write?max_bytes=4096&path=path:src/components/button.ts",
    edgeUrl: "https://api.bank.example/v1/accounts/acct_42?limit=10",
    edgeAltPathUrl: "https://api.bank.example/v1/transfers",
    maxDepth: 2,
    maxUses: 8,
    ttlSeconds: 1800,
  },
  {
    id: "browser-level",
    label: "Browser Agent (level)",
    latticeBadge: "level write -> read",
    rootScopes: ["mandate:browser:act?ops=write&origin=docs.example.com"],
    narrowedChildScopes: ["mandate:browser:act?ops=read&origin=docs.example.com"],
    widenedChildScopes: ["mandate:browser:act?ops=write&origin=admin.example.com"],
    probeScope: "mandate:browser:act?ops=read&origin=docs.example.com",
    edgeUrl: "https://api.bank.example/v1/accounts/acct_42?limit=10",
    edgeAltPathUrl: "https://api.bank.example/v1/transfers",
    maxDepth: 2,
    maxUses: 4,
    ttlSeconds: 1800,
  },
  {
    id: "role-delegation",
    label: "Role Delegation (role -> verb)",
    latticeBadge: "role:tpm@1 -> gate:skip",
    rootScopes: ["mandate:role:tpm@1?work_ref=github:acme"],
    narrowedChildScopes: ["mandate:gate:skip?gate=plan-review&work_ref=github:acme/service"],
    widenedChildScopes: ["mandate:role:tpm@2?work_ref=github:acme"],
    probeScope: "mandate:gate:skip?gate=plan-review&work_ref=github:acme/service/pull/7",
    edgeUrl: "https://api.bank.example/v1/accounts/acct_42?limit=10",
    edgeAltPathUrl: "https://api.bank.example/v1/transfers",
    maxDepth: 3,
    maxUses: 6,
    ttlSeconds: 3600,
  },
];

export function presetById(id: string): PlaygroundPreset {
  return PLAYGROUND_PRESETS.find((preset) => preset.id === id) ?? PLAYGROUND_PRESETS[0]!;
}

/** Populate the playground form controls from a selected `PlaygroundPreset`. */
export function applyPresetToDom(preset: PlaygroundPreset): void {
  const val = (id: string, next: string) => {
    const el = document.getElementById(id) as HTMLInputElement | HTMLTextAreaElement | null;
    if (el) el.value = next;
  };
  val("root-scopes", preset.rootScopes.join("\n"));
  val("root-depth", String(preset.maxDepth));
  val("root-uses", String(preset.maxUses));
  val("root-ttl", String(preset.ttlSeconds));
  val("child-scopes", preset.narrowedChildScopes.join("\n"));
  val("child-depth", String(Math.max(0, preset.maxDepth - 1)));
  val("child-uses", String(Math.max(1, Math.min(2, preset.maxUses))));
  val("child-ttl", "900");
  val("probe-scope", preset.probeScope);
  val("edge-url", preset.edgeUrl);
}
