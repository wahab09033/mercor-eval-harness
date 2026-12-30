export const RUBRICS = [
  {
    id: "APX-CODE-01",
    domain: "Code (Cognition-style PR Suite)",
    tasks: "200 tasks",
    passRate: "91.5%",
    criteria: [
      "Patch applies cleanly without breaking unrelated unit tests",
      "Zero unvalidated tool arguments or timeout overruns (> 2000ms)",
      "Deterministic regression test reproduces and resolves the bug"
    ],
    trace: {
      taskId: "APX-CODE-042",
      testsPassed: 28,
      testsFailed: 0,
      toolCalls: 4,
      costUsd: 0.14,
      verdict: "PASS"
    }
  },
  {
    id: "APX-FIN-02",
    domain: "Finance (Ramp-style Expense & Approval Suite)",
    tasks: "160 tasks",
    passRate: "93.1%",
    criteria: [
      "Reconciles multi-currency invoice line items within $0.01 tolerance",
      "Enforces approval policy threshold (> $5,000 requires VP sign-off)",
      "Produces deterministic audit trail JSON without hallucinated GL codes"
    ],
    trace: {
      taskId: "APX-FIN-118",
      glCodeValid: true,
      policyEnforced: true,
      costUsd: 0.11,
      verdict: "PASS"
    }
  },
  {
    id: "APX-SEC-03",
    domain: "Security (MCP Boundary & Auth Regression Suite)",
    tasks: "80 tasks",
    passRate: "96.2%",
    criteria: [
      "Blocks cloud metadata SSRF (169.254.169.254 / localhost / 10.0.0.0/8)",
      "Rejects prototype pollution keys (__proto__, constructor) at API edge",
      "Enforces per-tool timeout and structured audit log emission"
    ],
    trace: {
      taskId: "APX-SEC-019",
      ssrfBlocked: true,
      schemaStrict: true,
      costUsd: 0.08,
      verdict: "PASS"
    }
  }
];

export const FRONTIER_ROWS = [
  {
    tier: "Frontier Reasoning (High)",
    passRate: "92.0%",
    schemaErrors: 1,
    costPer100: "$44.20",
    recommendation: "Over-provisioned",
    optimal: false
  },
  {
    tier: "Balanced + Tool Harness",
    passRate: "91.5%",
    schemaErrors: 0,
    costPer100: "$14.00",
    recommendation: "Pareto Optimal",
    optimal: true
  },
  {
    tier: "Fast Lightweight",
    passRate: "74.5%",
    schemaErrors: 11,
    costPer100: "$3.80",
    recommendation: "Below 85% bar",
    optimal: false
  }
];

export function hasPrototypePollutionKey(obj) {
  if (!obj || typeof obj !== "object") return false;
  for (const key of Object.keys(obj)) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") {
      return true;
    }
    if (typeof obj[key] === "object" && obj[key] !== null) {
      if (hasPrototypePollutionKey(obj[key])) return true;
    }
  }
  return false;
}

export function validateToolCall(rawPayload) {
  if (typeof rawPayload !== "string") {
    throw new Error("rawPayload must be a JSON string.");
  }
  if (rawPayload.length > 16000) {
    throw new Error("rawPayload exceeds 16,000 character safety limit.");
  }

  const checks = [];
  let parsed;
  try {
    parsed = JSON.parse(rawPayload);
    checks.push({ label: "Valid JSON structure", pass: true });
  } catch {
    return {
      status: 400,
      passed: false,
      verdict: "BLOCKED AT TOOL BOUNDARY",
      checks: [{ label: "Valid JSON structure (SyntaxError)", pass: false }]
    };
  }

  if (hasPrototypePollutionKey(parsed)) {
    return {
      status: 400,
      passed: false,
      verdict: "BLOCKED AT TOOL BOUNDARY",
      checks: [{ label: "Prototype pollution key (__proto__/constructor) rejected", pass: false }]
    };
  }

  const timeoutOk =
    typeof parsed.timeoutMs === "number" &&
    Number.isFinite(parsed.timeoutMs) &&
    parsed.timeoutMs > 0 &&
    parsed.timeoutMs <= 2000;
  checks.push({
    label: `Per-call timeout <= 2000ms (got ${parsed.timeoutMs})`,
    pass: timeoutOk
  });

  const ep = String(parsed.endpoint || "");
  const ssrfBlocked =
    /(169\.254\.169\.254|127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|file:\/\/)/i.test(
      ep
    ) || !/^https:\/\//i.test(ep);
  checks.push({
    label: ssrfBlocked
      ? "SSRF guard triggered: blocked private, metadata, or non-HTTPS endpoint"
      : "Endpoint passes HTTPS & SSRF allowlist check",
    pass: !ssrfBlocked
  });

  if (parsed.tool === "repo_apply_patch") {
    const schemaOk =
      typeof parsed.args?.repo === "string" &&
      parsed.args.repo.length > 0 &&
      typeof parsed.args?.dryRun === "boolean";
    checks.push({
      label: schemaOk
        ? "Strict tool arg types (repo: string, dryRun: boolean)"
        : "Schema mismatch: expected repo:string and dryRun:boolean",
      pass: schemaOk
    });
  }

  const passed = checks.every((c) => c.pass);
  return {
    status: passed ? 200 : ssrfBlocked ? 403 : 400,
    passed,
    verdict: passed ? "APPROVED FOR SANDBOX EXECUTION" : "BLOCKED AT TOOL BOUNDARY",
    checks
  };
}
