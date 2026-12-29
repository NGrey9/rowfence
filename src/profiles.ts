import type { PolicyProfile } from "./types.ts";

export const BUILTIN_PROFILES: Record<string, PolicyProfile> = {
  "solo-indie": {
    name: "solo-indie",
    description:
      "Fast guardrails for solo indie hackers & Supabase prototypes: blocks CRITICAL tenant leaks while reporting HIGH/MEDIUM as advisory.",
    failOn: ["CRITICAL"],
    disabledRules: [],
    complianceFrameworks: ["OWASP-API-2023"],
  },
  "agency-client": {
    name: "agency-client",
    description:
      "Production agency delivery standard: blocks CRITICAL and HIGH findings including missing TO roles, missing WITH CHECK, sensitive anon GRANTs, locking indexes, NOT NULL without DEFAULT, and unguarded destructive DDL.",
    failOn: ["CRITICAL", "HIGH"],
    disabledRules: [],
    complianceFrameworks: ["OWASP-API-2023", "CWE-Top-25"],
  },
  "regulated-soc2": {
    name: "regulated-soc2",
    description:
      "Enterprise & SOC 2 / ISO 27001 / GDPR compliance gate: blocks CRITICAL, HIGH, and MEDIUM findings including FORCE ROW LEVEL SECURITY, storage.objects path scoping, and RLS predicate column indexing.",
    failOn: ["CRITICAL", "HIGH", "MEDIUM"],
    disabledRules: [],
    complianceFrameworks: ["SOC2-CC6.1", "ISO27001-A.8.3", "GDPR-Art.32"],
  },
  "ci-strict-gate": {
    name: "ci-strict-gate",
    description:
      "Zero-tolerance pull request CI merge gate: fails with exit code 2 on any CRITICAL, HIGH, or MEDIUM security or zero-downtime migration violation.",
    failOn: ["CRITICAL", "HIGH", "MEDIUM"],
    maxFindings: 0,
    disabledRules: [],
    complianceFrameworks: ["SOC2-CC6.1", "OWASP-API-2023", "Zero-Downtime-DDL"],
  },
};

export const PROFILE_NAMES = Object.keys(BUILTIN_PROFILES);

export function resolveProfile(nameOrProfile?: string | PolicyProfile): PolicyProfile {
  if (!nameOrProfile) return BUILTIN_PROFILES["agency-client"];
  if (typeof nameOrProfile !== "string") return nameOrProfile;
  const found = BUILTIN_PROFILES[nameOrProfile];
  if (!found) {
    throw new Error(
      `Unknown RowFence profile "${nameOrProfile}". Supported profiles: ${PROFILE_NAMES.join(", ")}`,
    );
  }
  return found;
}
