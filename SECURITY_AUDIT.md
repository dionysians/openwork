# OpenWork Security Audit Report

**Date**: 2026-02-08
**Scope**: Full codebase security review across all 6 packages

## Summary

| Severity | Count |
|----------|-------|
| Critical | 2 |
| High | 5 |
| Medium | 7 |
| Low | 5 |
| **Total** | **19** |

---

## Critical

### 1. Remote Code Execution via `curl | bash`

**File**: `packages/desktop/src-tauri/src/commands/engine.rs:174-176`

```rust
let output = std::process::Command::new("bash")
    .arg("-lc")
    .arg("curl -fsSL https://opencode.ai/install | bash")
```

**Risk**: If the remote script is compromised or intercepted (MITM), arbitrary code runs on the user's machine.

**Recommendation**: Download script → verify SHA-256 checksum → execute. Or use native Rust installation logic.

---

### 2. Token Store - Plaintext File Without Permission Control

**File**: `packages/server/src/tokens.ts:67-75`

```typescript
await writeFile(path, JSON.stringify(payload, null, 2) + "\n", "utf8");
```

**Risk**: Token hashes stored as plaintext JSON in `~/.config/openwork/tokens.json`. No explicit file permissions set — defaults may be world-readable (0644) on multi-user systems.

**Recommendation**:
- Set file permissions to `0o600` on write
- Consider system keychain integration (macOS Keychain, Linux Secret Service)
- Encrypt token store at rest with AES-256

---

## High

### 3. Timing Attack on Host Token

**File**: `packages/server/src/server.ts:517`

```typescript
if (hostToken && hostToken === config.hostToken) {
```

**Risk**: Non-constant-time string comparison. Attackers can measure response times to brute-force the host token character by character.

**Recommendation**: Use `crypto.timingSafeEqual()`.

---

### 4. Default CORS Allows All Origins

**File**: `packages/server/src/config.ts:288`

```typescript
const corsOrigins = cli.corsOrigins ?? parsedEnvCors ?? fileConfig.corsOrigins ?? ["*"];
```

**Risk**: Any website can make cross-origin requests to the API. Combined with Authorization headers, enables full CSRF attacks.

**Recommendation**: Default to `[]` (deny all). Require explicit configuration.

---

### 5. Header Injection via Content-Disposition

**File**: `packages/server/src/server.ts:1193`

```typescript
headers.set("Content-Disposition", `attachment; filename="${basename(relativePath)}"`);
```

**Risk**: Unescaped filename allows injection of additional HTTP headers.

**Recommendation**: Use RFC 5987 encoding or strict character whitelist for filenames.

---

### 6. XSS in Markdown Link Rendering

**File**: `packages/app/src/app/components/part-view.tsx:91-105`

```typescript
renderer.link = ({ href, title, text }) => {
    return `... ${text} ...`; // text is NOT escaped
};
```

**Risk**: `href` and `title` are escaped, but `text` is inserted raw. Malicious link text can inject scripts.

**Recommendation**: Apply `escapeHtml()` to `text`. Add CSP headers as defense-in-depth.

---

### 7. Sensitive Tokens Written to Disk in Shell Scripts

**File**: `packages/headless/src/cli.ts:2471-2480`

```typescript
`--token ${shQuote(options.openwork.token)} --host-token ${shQuote(options.openwork.hostToken)}`
```

**Risk**: Tokens embedded in shell script files persisted to disk. Also visible via `/proc/<pid>/cmdline` on Linux.

**Recommendation**: Pass tokens via environment variables, not command-line arguments.

---

## Medium

### 8. SSRF via Proxy baseUrl

**File**: `packages/server/src/server.ts:369-426`

**Risk**: User-controlled `workspace.baseUrl` used to proxy requests. Can target internal services.

**Recommendation**: Whitelist protocols (http/https only), filter private IP ranges.

---

### 9. Token Store Path Hijacking via Environment Variable

**File**: `packages/server/src/tokens.ts:27-29`

```typescript
const override = (process.env.OPENWORK_TOKEN_STORE ?? "").trim();
if (override) return resolve(override); // No path validation
```

**Risk**: `OPENWORK_TOKEN_STORE` can redirect token storage to arbitrary filesystem locations.

**Recommendation**: Restrict to `~/.config/openwork/` or other safe directories.

---

### 10. No Rate Limiting

**Scope**: All API endpoints

**Risk**: Unlimited brute-force attempts on authentication, token creation, and all operations.

**Recommendation**: Implement per-IP rate limiting (e.g., 10 req/min) on auth endpoints.

---

### 11. Missing Security Response Headers

**Scope**: All HTTP responses

**Risk**: No CSP, X-Frame-Options, X-Content-Type-Options, or HSTS headers.

**Recommendation**: Add standard security headers globally.

---

### 12. No JSON Request Body Size Limit

**File**: `packages/server/src/server.ts:1639-1646`

**Risk**: Unbounded JSON parsing enables memory exhaustion DoS.

**Recommendation**: Enforce max body size (e.g., 1MB).

---

### 13. MCP Remote URL Not Validated

**File**: `packages/server/src/server.ts:1333-1349`

**Risk**: Remote MCP URLs not filtered for private IPs or dangerous protocols.

**Recommendation**: Validate URL protocol and block internal network addresses.

---

### 14. Path Validation Silent Fallback

**File**: `packages/server/src/paths.ts`

```typescript
const resolvedCandidate = await realpath(candidate).catch(() => candidate);
```

**Risk**: Failed `realpath` silently falls back to unresolved path, potentially bypassing path traversal checks.

**Recommendation**: Distinguish "file not found" from other errors. Only allow fallback for ENOENT.

---

## Low

### 15. innerHTML for Translation Strings

**File**: `packages/app/src/app/components/reset-modal.tsx`

**Risk**: Minimal. If translation source is compromised, XSS is possible.

### 16. Prototype Pollution Risk

**File**: `packages/server/src/server.ts:1868-1943`

**Risk**: Object spread operations partially mitigated by `ensurePlainObject()`.

### 17. Release Scripts Use execSync with String Concatenation

**File**: `scripts/release/ship.mjs:36,92`

**Risk**: Internal dev scripts only. Could become vulnerable if extended.

### 18. Token Generation Entropy

**File**: `packages/server/src/tokens.ts:106`

**Risk**: Uses `shortId()` (confirmed `randomUUID()` internally). Consider `crypto.randomBytes(32)` for explicit cryptographic strength.

### 19. Approval System Race Condition

**File**: `packages/server/src/approvals.ts:41-65`

**Risk**: Concurrent responses may silently drop the second one.

---

## Strengths

- **Path traversal protection**: Well-implemented `resolveSafeChildPath()` + `realpath()` checks
- **Command execution safety**: Uses `spawn()` with array arguments, no shell injection
- **Shell quoting**: Correct `shQuote()` implementation
- **Token scope model**: Proper owner/collaborator/viewer hierarchy
- **Route auth coverage**: All non-public endpoints require authentication
- **Audit logging**: JSONL format records all mutations
- **.gitignore**: Correctly excludes sensitive files

---

## Remediation Priority

| Priority | Issues | Effort |
|----------|--------|--------|
| Immediate | #1 (curl\|bash), #2 (file perms), #3 (timing attack) | Small-Medium |
| This week | #4 (CORS), #5 (header injection), #6 (XSS) | Small |
| Short-term | #7-#14 (SSRF, rate limiting, security headers) | Medium |
| Long-term | #15-#19 (low severity) | Small |
