export const AUTHORIZE_PRESETS = [
  {
    id: "compound-travel",
    name: "Compound Travel + Buy",
    badge: "2 scopes",
    scopes: [
      "mandate:brief:read?topic=topic:travel",
      "mandate:payments:spend?currency=GBP&max=2000",
    ],
    maxUses: "4",
    ttlSeconds: "3600",
    label: "London Travel + GBP 20 Spend",
  },
  {
    id: "crossmint-cap",
    name: "Crossmint Spend Cap",
    badge: "Crossmint",
    scopes: ["mandate:payments:spend?currency=GBP&max=1500&rail=crossmint"],
    maxUses: "3",
    ttlSeconds: "3600",
    label: "Crossmint GBP 15 Cap",
  },
  {
    id: "agentcard-vc",
    name: "AgentCard Virtual Card",
    badge: "AgentCard",
    scopes: ["mandate:payments:spend?currency=USD&max=2500&rail=agentcard"],
    maxUses: "2",
    ttlSeconds: "3600",
    label: "AgentCard USD 25 Card",
  },
] as const;
