import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { scanConfigObject, scanPaths } from "../src/scanner.mjs";
import { toSarif } from "../src/sarif.mjs";

const ROOT = path.resolve(import.meta.dirname, "..");

test("detects critical and high issues in vulnerable-mcp.json", () => {
  const vulnerable = JSON.parse(fs.readFileSync(path.join(ROOT, "examples/vulnerable-mcp.json"), "utf8"));
  const findings = scanConfigObject(vulnerable, "examples/vulnerable-mcp.json");
  const ids = new Set(findings.map((f) => f.ruleId));

  assert.ok(ids.has("MCP-001"), "expected prompt injection finding MCP-001");
  assert.ok(ids.has("MCP-002"), "expected hardcoded secret finding MCP-002");
  assert.ok(ids.has("MCP-003"), "expected unpinned npx finding MCP-003");
  assert.ok(ids.has("MCP-004"), "expected broad ~/.ssh path finding MCP-004");
  assert.ok(ids.has("MCP-005"), "expected plaintext remote http finding MCP-005");
  assert.ok(ids.has("MCP-006"), "expected alwaysAllow wildcard finding MCP-006");
});

test("hardened-mcp.json passes with zero findings", () => {
  const result = scanPaths([path.join(ROOT, "examples/hardened-mcp.json")]);
  assert.equal(result.summary.filesScanned, 1);
  assert.equal(result.summary.totalFindings, 0);
});

test("emits valid SARIF 2.1.0 output", () => {
  const result = scanPaths([path.join(ROOT, "examples/vulnerable-mcp.json")]);
  const sarif = toSarif(result, "1.0.0");
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.ok(sarif.runs[0].tool.driver.rules.length >= 6);
  assert.ok(sarif.runs[0].results.length >= 6);
});

test("CLI exits 0 on hardened config and 1 on vulnerable config", () => {
  const bin = path.join(ROOT, "bin/mcp-audit.mjs");
  execFileSync("node", [bin, path.join(ROOT, "examples/hardened-mcp.json"), "--format", "json"]);

  assert.throws(() => {
    execFileSync("node", [bin, path.join(ROOT, "examples/vulnerable-mcp.json"), "--fail-on", "high"]);
  });
});

test("VS Code extension manifest declares valid command and activation events", () => {
  const extPkg = JSON.parse(fs.readFileSync(path.join(ROOT, "vscode-extension/package.json"), "utf8"));
  assert.equal(extPkg.publisher, "cybrxprt");
  assert.equal(extPkg.contributes.commands[0].command, "cybrxprt.auditMcpConfigs");
  assert.ok(fs.existsSync(path.join(ROOT, "vscode-extension/extension.js")));
});
