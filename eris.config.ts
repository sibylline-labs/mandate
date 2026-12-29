/** How `eris` runs this repo. `eris` reads it as text, so every value is a literal. Architecture is in `pragma.ts`. */
export default {
  kind: "root",
  service: "mandate",
  repo: { github: "mandate" },
  discover: { language: "typescript", paths: ["packages"] },
  ci: {
    local: {
      command: "bun run ci",
      gates: {
        build: "bun run build",
        typecheck: "bun run typecheck",
        "lint-ast-grep": "bun run lint:ast-grep",
        "lint-hygiene": "bun run lint:hygiene",
        "lint-scrub": "bun run lint:scrub",
        "pragma-lint": "bun run lint:pragma",
        "test-bun": "bun run test:bun",
        "test-node": "bun run test:node",
        "test-workerd": "bun run test:workerd",
      },
    },
  },
};
