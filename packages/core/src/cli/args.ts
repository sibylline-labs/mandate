/**
 * Zero-dependency CLI argument parser supporting `--flag value`, `--flag=value`,
 * repeatable options, boolean flags, and `--` passthrough arguments for `exec`.
 */

export interface FlagSpec {
  readonly type: "string" | "boolean";
  readonly multiple?: boolean;
}

export interface ParsedCliArgs {
  readonly flags: Record<string, string | boolean | ReadonlyArray<string>>;
  readonly positionals: ReadonlyArray<string>;
  readonly passthrough: ReadonlyArray<string>;
}

export function parseCliArgs(
  argv: ReadonlyArray<string>,
  schema: Readonly<Record<string, FlagSpec>>,
): { readonly ok: true; readonly parsed: ParsedCliArgs } | { readonly ok: false; readonly message: string } {
  const flags: Record<string, string | boolean | Array<string>> = {};
  const positionals: Array<string> = [];
  let passthrough: Array<string> = [];

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token === "--") {
      passthrough = argv.slice(i + 1);
      break;
    }
    if (!token.startsWith("--") || token === "--") {
      if (token.startsWith("-") && token !== "-") {
        return { ok: false, message: `Unknown short flag: ${token}` };
      }
      positionals.push(token);
      continue;
    }

    const eq = token.indexOf("=");
    const name = eq === -1 ? token.slice(2) : token.slice(2, eq);
    const spec = Object.hasOwn(schema, name) ? schema[name] : undefined;
    if (spec === undefined) {
      return { ok: false, message: `Unknown flag: --${name}` };
    }

    if (spec.type === "boolean") {
      if (eq !== -1) {
        return { ok: false, message: `Flag --${name} does not take a value` };
      }
      flags[name] = true;
      continue;
    }

    let value: string | undefined;
    if (eq !== -1) {
      value = token.slice(eq + 1);
    } else if (i + 1 < argv.length) {
      value = argv[++i];
    }
    if (value === undefined) {
      return { ok: false, message: `Flag --${name} requires a value` };
    }
    if (spec.multiple) {
      const existing = flags[name];
      if (Array.isArray(existing)) existing.push(value);
      else flags[name] = [value];
    } else {
      flags[name] = value;
    }
  }

  return { ok: true, parsed: { flags, positionals, passthrough } };
}

export function strFlag(parsed: ParsedCliArgs, name: string): string | undefined {
  const v = parsed.flags[name];
  return typeof v === "string" ? v : undefined;
}

export function strListFlag(parsed: ParsedCliArgs, name: string): ReadonlyArray<string> {
  const v = parsed.flags[name];
  if (Array.isArray(v)) return v;
  return typeof v === "string" ? [v] : [];
}

export function boolFlag(parsed: ParsedCliArgs, name: string): boolean {
  return parsed.flags[name] === true;
}

export function intFlag(parsed: ParsedCliArgs, name: string): number | undefined {
  const raw = strFlag(parsed, name);
  if (raw === undefined) return undefined;
  if (!/^(?:0|[1-9][0-9]*)$/.test(raw)) return Number.NaN;
  return Number(raw);
}
