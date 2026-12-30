# Mercor APEX Benchmark & MCP Tool-Boundary Eval Harness

Deterministic agent tool-boundary validator (runtime JSON schema checks, per-call timeout ceilings, SSRF allowlists), Production Rubrics & APEX eval explorer, and Cost x Performance Frontier console designed for Mercor.

## Features
- **MCP Tool-Boundary Validator (`/api/boundary/validate`):** Enforces valid JSON, strict arg typing, `timeoutMs <= 2000`, HTTPS-only endpoints, and cloud metadata / RFC1918 SSRF blocking.
- **Production Rubrics & APEX Suites (`/api/rubrics`):** Expert pass/fail criteria and deterministic audit traces across Code, Finance, and Security suites.
- **Cost x Performance Frontier (`/api/frontier`):** Compares model tiers by pass rate, schema error count, and cost per 100 tasks.
- **Security Controls:** Strict CSP, HSTS, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, payload size caps, rate limiting, and prototype-pollution rejection.

## Local Run & Tests
```bash
npm test
npm start
```
