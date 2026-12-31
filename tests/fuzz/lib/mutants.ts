/**
 * Security mutants: every way to switch off one guard in the files that decide whether something is allowed.
 * They are generated from the syntax tree, so a new guard gets mutants without anyone listing it.
 */

import { readFileSync } from "node:fs";
import ts from "typescript";

export interface Mutant {
  /** Stable across unrelated edits: file, enclosing function, operator, and the mutated source text. */
  readonly id: string;
  readonly file: string;
  readonly line: number;
  readonly code: string;
}

interface Edit {
  readonly operator: string;
  readonly node: ts.Node;
  readonly text: string;
}

/** Files whose guards must all be load-bearing. */
export const TARGETS: ReadonlyArray<string> = [
  ...["crypto/der", "crypto/jwk", "crypto/jws", "crypto/webauthn", "encoding/base64url", "errors/redact", "scope/grammar", "scope/narrows", "scope/ref", "claims/closed", "claims/validate",
    "offline/root-keys", "offline/verify", "offline/attenuate", "offline/attestation", "http/verify", "http/replay", "online/stamp", "spend/ledger", "spend/plan", "spend/sql-store"].map((f) => `packages/core/src/core/${f}.ts`),
  "packages/core/src/testing/memory-authority.ts",
  "packages/core/src/testing/memory-requests.ts",
  "packages/core/src/testing/memory-spend.ts",
  "packages/core/src/cli/commands/exec.ts",
  "packages/core/src/cli/root-keys.ts",
  ...["card-authorizer", "card-request", "card-verify", "gate", "gate-hops", "gate-online", "gate-verify", "hold-store", "store"].map((f) => `packages/payments/src/${f}.ts`),
  ...["extract", "verify", "middleware", "offline-uses"].map((f) => `packages/mcp/src/${f}.ts`),
  ...["approval", "credential", "verifier", "offline-uses"].map((f) => `packages/executor/src/${f}.ts`),
];

const FLIPS = new Map<ts.SyntaxKind, string>([
  [ts.SyntaxKind.LessThanToken, "<="],
  [ts.SyntaxKind.LessThanEqualsToken, "<"],
  [ts.SyntaxKind.GreaterThanToken, ">="],
  [ts.SyntaxKind.GreaterThanEqualsToken, ">"],
]);

const bare = (node: ts.Expression): ts.Expression => (ts.isParenthesizedExpression(node) ? bare(node.expression) : node);

/** The operands of a chain of one logical operator. */
function operands(node: ts.Expression, operator: ts.SyntaxKind): ReadonlyArray<ts.Expression> {
  const inner = bare(node);
  return ts.isBinaryExpression(inner) && inner.operatorToken.kind === operator ? [...operands(inner.left, operator), ...operands(inner.right, operator)] : [inner];
}

function exits(statement: ts.Statement): boolean {
  if (ts.isReturnStatement(statement) || ts.isThrowStatement(statement)) return true;
  return ts.isBlock(statement) && statement.statements.length > 0 && exits(statement.statements.at(-1)!);
}

/** Neutral element of each logical operator: replacing an operand with it removes that operand. */
const CHAINS = [
  [ts.SyntaxKind.BarBarToken, "false"],
  [ts.SyntaxKind.AmpersandAmpersandToken, "true"],
] as const;

function editsAt(node: ts.Node): Array<Edit> {
  const edits: Array<Edit> = [];
  const isLoop = (n: ts.Node): boolean => ts.isForStatement(n) || ts.isWhileStatement(n);
  if (ts.isIfStatement(node) && node.elseStatement === undefined && exits(node.thenStatement)) edits.push({ operator: "guard-off", node: node.expression, text: "false" });
  if (ts.isBinaryExpression(node)) {
    const flip = FLIPS.get(node.operatorToken.kind);
    if (flip !== undefined && !isLoop(node.parent)) edits.push({ operator: "boundary", node: node.operatorToken, text: flip });
    for (const [operator, neutral] of CHAINS) {
      const isTop = node.operatorToken.kind === operator && !(ts.isBinaryExpression(node.parent) && node.parent.operatorToken.kind === operator);
      if (isTop && !isLoop(node.parent)) for (const part of operands(node, operator)) edits.push({ operator: "check-off", node: part, text: neutral });
    }
  }
  if (ts.isPropertyAccessExpression(node) && node.name.text === "every") edits.push({ operator: "every-to-some", node: node.name, text: "some" });
  if (ts.isPropertyAssignment(node) && node.name.getText() === "shell") edits.push({ operator: "shell-on", node: node.initializer, text: "true" });
  if (ts.isCallExpression(node) && /\btransactionSync$/.test(node.expression.getText())) edits.push({ operator: "no-transaction", node, text: `${node.arguments[0]!.getText()}()` });
  if (ts.isConditionalExpression(node) && [node.whenTrue, node.whenFalse].some((n) => n.kind === ts.SyntaxKind.NullKeyword || /^refused\(|"[a-z_]+"$/.test(n.getText()))) {
    edits.push({ operator: "choose-first", node: node.condition, text: "true" }, { operator: "choose-second", node: node.condition, text: "false" });
  }
  return edits;
}

function enclosing(node: ts.Node): string {
  for (let n: ts.Node | undefined = node.parent; n !== undefined; n = n.parent) {
    if (ts.isFunctionDeclaration(n) && n.name !== undefined) return n.name.text;
    if ((ts.isVariableDeclaration(n) || ts.isPropertyAssignment(n)) && /=>|function/.test(n.initializer?.getText() ?? "")) return n.name.getText();
  }
  return "module";
}

export function mutantsOf(file: string): Array<Mutant> {
  const source = readFileSync(file, "utf8");
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.ES2022, true);
  const seen = new Map<string, number>();
  const out: Array<Mutant> = [];
  const visit = (node: ts.Node): void => {
    for (const { operator, node: at, text } of editsAt(node)) {
      const shown = (operator === "boundary" ? at.parent : at).getText().replace(/\s+/g, " ").slice(0, 100);
      const base = `${file} ${enclosing(at)} ${operator} \`${shown}\``;
      const n = (seen.get(base) ?? 0) + 1;
      seen.set(base, n);
      const mutated = source.slice(0, at.getStart()) + `(${text})`.replace(/^\(([<>]=?|some)\)$/, "$1") + source.slice(at.getEnd());
      out.push({ id: n === 1 ? base : `${base} #${n}`, file, line: tree.getLineAndCharacterOfPosition(at.getStart()).line + 1, code: mutated });
    }
    ts.forEachChild(node, visit);
  };
  visit(tree);
  return out;
}

/** The compiled form that replaces this source file's output in a copy of `dist`. */
export function compile({ file, code }: Mutant): { readonly path: string; readonly js: string } {
  const js = ts.transpileModule(code, { fileName: file, compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ES2022, verbatimModuleSyntax: false } }).outputText;
  return { path: file.replace("/src/", "/dist/").replace(/\.ts$/, ".js"), js };
}
