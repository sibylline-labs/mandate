/** Plain-text rendering of a lab report. */

import type { LabReport, LabStep, ScenarioResult } from "../types.js";
import { labPassed } from "../lab.js";
import { pounds } from "../world.js";

const WIDTH = 96;
const MARK: Readonly<Record<LabStep["outcome"], string>> = { ok: "ok     ", refused: "refused", exploited: "EXPLOIT" };

function wrap(text: string, indent: string): string {
  const lines: Array<string> = [];
  let line = "";
  for (const word of text.split(" ")) {
    if (line.length > 0 && indent.length + line.length + 1 + word.length > WIDTH) {
      lines.push(line);
      line = word;
    } else {
      line = line.length === 0 ? word : `${line} ${word}`;
    }
  }
  return [...lines, line].map((l) => indent + l).join("\n");
}

const bullet = (text: string) => wrap(text, "      ").replace(/^ {6}/, "    - ");
const renderStep = (s: LabStep) => `    ${MARK[s.outcome]}  ${s.actor} ${s.action}\n               ${s.detail}`;

function renderScenario(s: ScenarioResult, index: number): string {
  const lines = [
    `${index + 1}. ${s.title}`,
    `   Target: ${s.target}`,
    "",
    wrap(s.finding, "   "),
    "",
    `  Upstream model: ${pounds(s.upstream.exposedMinor)} outside the user's intent, ${s.upstream.reach}`,
    ...s.upstream.steps.map(renderStep),
  ];
  if (s.concurrency !== undefined) {
    const { counterexample } = s.concurrency.vulnerable;
    lines.push(
      `    Shortest failing schedule, seed ${counterexample.seed} (amounts in pence):`,
      ...counterexample.minimalSteps.map((m) => `      ${m.step}. ${m.actor} ${m.op}${m.fault !== undefined ? ` [${m.fault}]` : ""}`),
    );
  }
  lines.push(
    "",
    `  Mandate: ${pounds(s.mandate.exposedMinor)}, ${s.mandate.blocked ? "blocked" : "NOT BLOCKED"}`,
    ...s.mandate.steps.map(renderStep),
  );
  if (s.concurrency !== undefined) {
    lines.push(`    ${s.concurrency.hold.seedsRun} seeded schedules, no overspend and nothing settled after revocation`);
  }
  lines.push("", "  In fairness:", ...s.concessions.map(bullet), "", "  Sources:");
  for (const c of s.citations) lines.push(`    ${c.source}, ${c.section}`, wrap(`"${c.quote}"`, "      "), `      ${c.url}`);
  return lines.join("\n");
}

export function renderReport(report: LabReport, run: { readonly digest: string; readonly elapsedMs: number }): string {
  const { summary } = report;
  const rule = "-".repeat(WIDTH);
  return [
    "Mandate attack lab: AP2 v0.2 and Verifiable Intent v0.1",
    rule,
    ...report.scenarios.flatMap((s, i) => [renderScenario(s, i), rule]),
    `${summary.reproduced}/${summary.total} attacks reproduced on the upstream models`,
    `${summary.blocked}/${summary.total} blocked by Mandate, ${pounds(summary.mandateExposedMinor)} authorised outside the user's intent`,
    "",
    "Limits of this lab:",
    ...report.limits.map((l) => bullet(l)),
    "",
    `Trace sha256 ${run.digest}`,
    `${labPassed(report) ? "PASS" : "FAIL"} in ${Math.round(run.elapsedMs)} ms`,
  ].join("\n");
}
