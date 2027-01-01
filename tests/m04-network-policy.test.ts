import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { extractClientIp, ipMatchesCidr, NetworkPolicyEngine } from "../core/network-policy.ts";

test("M04: Trusted proxy IP extraction blocks spoofing, CIDR IPv4/IPv6 matching, TTL expiry, rate limit 429, and rollback", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "v8box-m04-"));
  try {
    // Direct untrusted peer cannot spoof X-Forwarded-For or CF-Connecting-IP
    assert.equal(
      extractClientIp("203.0.113.5", { "x-forwarded-for": "1.2.3.4", "cf-connecting-ip": "5.6.7.8" }, ["10.0.0.0/8"]),
      "203.0.113.5",
    );
    // Trusted reverse proxy forwards real client IP
    assert.equal(
      extractClientIp("10.0.0.2", { "x-forwarded-for": "198.51.100.9, 10.0.0.2" }, ["10.0.0.0/8"]),
      "198.51.100.9",
    );

    // IPv4 & IPv6 CIDR matching
    assert.equal(ipMatchesCidr("198.51.100.42", "198.51.100.0/24"), true);
    assert.equal(ipMatchesCidr("198.51.101.1", "198.51.100.0/24"), false);
    assert.equal(ipMatchesCidr("2001:db8::1", "2001:db8::/32"), true);
    assert.equal(ipMatchesCidr("2001:db9::1", "2001:db8::/32"), false);

    const file = path.join(tmp, "policy.json");
    const engine = new NetworkPolicyEngine(file);
    engine.addRule({ priority: 10, action: "deny", cidr: "198.51.100.0/24", reason: "Abusive subnet" });
    engine.addRule({
      priority: 5,
      action: "deny",
      cidr: "2001:db8::/32",
      reason: "Temporary IPv6 block",
      expiresAt: new Date(1000).toISOString(),
    });
    engine.addRateLimit({ pathPrefix: "/run/", limit: 2, windowMs: 60_000 });

    // Blocked IPv4
    const denied = engine.evaluate({ clientIp: "198.51.100.5", method: "GET", path: "/run/a", nowMs: 5000 });
    assert.equal(denied.allowed, false);
    assert.equal(denied.status, 403);

    // Expired IPv6 block is allowed at nowMs=5000
    const expiredOk = engine.evaluate({ clientIp: "2001:db8::9", method: "GET", path: "/pages/x", nowMs: 5000 });
    assert.equal(expiredOk.allowed, true);

    // Per-route rate limit: 2 allowed, 3rd returns 429 with Retry-After
    assert.equal(engine.evaluate({ clientIp: "203.0.113.10", method: "GET", path: "/run/api", nowMs: 5000 }).allowed, true);
    assert.equal(engine.evaluate({ clientIp: "203.0.113.10", method: "GET", path: "/run/api", nowMs: 5001 }).allowed, true);
    const limited = engine.evaluate({ clientIp: "203.0.113.10", method: "GET", path: "/run/api", nowMs: 5002 });
    assert.equal(limited.allowed, false);
    assert.equal(limited.status, 429);
    assert.ok((limited.retryAfter ?? 0) >= 1);

    // Restart persistence
    const reloaded = new NetworkPolicyEngine(file);
    assert.equal(reloaded.listRules().length, 2);
    assert.ok(reloaded.listEvents().length >= 2);

    // Rule rollback
    engine.addRule({ priority: 1, action: "deny", cidr: "203.0.113.10/32", reason: "Accidental block" });
    assert.equal(engine.evaluate({ clientIp: "203.0.113.10", method: "GET", path: "/pages/home", nowMs: 5000 }).allowed, false);
    assert.equal(engine.rollbackRules(), true);
    assert.equal(engine.evaluate({ clientIp: "203.0.113.10", method: "GET", path: "/pages/home", nowMs: 5000 }).allowed, true);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
