/**
 * Default runtime configuration for the Mandate Executor demo app.
 * Overridable via `mandate.configure` or by passing options to `createMandateDemoApp`.
 */

export interface MandateDemoAppConfig {
  readonly authorityUrl?: string | null;
  readonly expectedRpId?: string;
  readonly expectedOrigin?: string | null;
  readonly allowInsecureHttp?: boolean;
  readonly defaultSession?: string;
  readonly signUrlTemplate?: string | null;
}

export interface ResolvedDemoAppConfig {
  authorityUrl: string | null;
  expectedRpId: string;
  expectedOrigin: string | null;
  allowInsecureHttp: boolean;
  defaultSession: string;
  signUrlTemplate: string | null;
  updatedAt: number;
}

export const DEFAULT_DEMO_CONFIG: MandateDemoAppConfig = {
  authorityUrl: null,
  expectedRpId: "localhost",
  expectedOrigin: null,
  allowInsecureHttp: false,
  defaultSession: "executor:mandate-demo",
  signUrlTemplate: null,
};

export function resolveDemoConfig(input: MandateDemoAppConfig = {}): ResolvedDemoAppConfig {
  return {
    authorityUrl: input.authorityUrl ?? DEFAULT_DEMO_CONFIG.authorityUrl ?? null,
    expectedRpId: input.expectedRpId ?? DEFAULT_DEMO_CONFIG.expectedRpId ?? "localhost",
    expectedOrigin: input.expectedOrigin ?? DEFAULT_DEMO_CONFIG.expectedOrigin ?? null,
    allowInsecureHttp: input.allowInsecureHttp ?? DEFAULT_DEMO_CONFIG.allowInsecureHttp ?? false,
    defaultSession: input.defaultSession ?? DEFAULT_DEMO_CONFIG.defaultSession ?? "executor:mandate-demo",
    signUrlTemplate: input.signUrlTemplate ?? DEFAULT_DEMO_CONFIG.signUrlTemplate ?? null,
    updatedAt: Math.floor(Date.now() / 1000),
  };
}
