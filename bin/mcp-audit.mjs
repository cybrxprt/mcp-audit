#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanPaths } from "../src/scanner.mjs";
import { meetsThreshold } from "../src/rules.mjs";
import { toSarif } from "../src/sarif.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));

function printHelp() {
  console.log(`mcp-audit v${pkg.version} (cybrxprt)
Zero-dependency security scanner for MCP server configurations and tool schemas.

Usage:
  mcp-audit [paths...] [options]

Options:
  --format <table|json|sarif>   Output format (default: table)
  --fail-on <level|none>        Exit 1 if findings >= level: critical|high|medium|low|none (default: high)
  --out <file>                  Write report output to file instead of stdout
  -h, --help                    Show help
  -v, --version                 Show version

Examples:
  mcp-audit .
  mcp-audit ~/.cursor/mcp.json --format json
  mcp-audit examples/vulnerable-mcp.json --format sarif --out mcp.sarif
`);
}

function parseArgs(argv) {
  const opts = {
    targets: [],
    format: "table",
    failOn: "high",
    out: null,
    help: false,
    version: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") opts.help = true;
    else if (a === "-v" || a === "--version") opts.version = true;
    else if (a === "--format" && argv[i + 1]) opts.format = argv[++i];
    else if (a === "--fail-on" && argv[i + 1]) opts.failOn = argv[++i];
    else if (a === "--out" && argv[i + 1]) opts.out = argv[++i];
    else if (a.startsWith("-")) {
      console.error(`Unknown option: ${a}`);
      process.exit(2);
    } else {
      opts.targets.push(a);
    }
  }
  if (opts.targets.length === 0) opts.targets.push(".");
  return opts;
}

function formatTable(result) {
  const lines = [];
  lines.push(`cybrxprt mcp-audit v${pkg.version}`);
  lines.push(`Scanned files: ${result.summary.filesScanned} | Findings: ${result.summary.totalFindings} (critical=${result.summary.bySeverity.critical}, high=${result.summary.bySeverity.high}, medium=${result.summary.bySeverity.medium})`);
  lines.push("");

  if (result.parseErrors.length > 0) {
    lines.push("Parse Errors:");
    for (const pe of result.parseErrors) {
      lines.push(`  - ${pe.file}: ${pe.error}`);
    }
    lines.push("");
  }

  if (result.findings.length === 0) {
    lines.push("PASS: No MCP security issues detected.");
    return lines.join("\n");
  }

  for (const f of result.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId} | ${f.subject}`);
    lines.push(`  File: ${path.relative(process.cwd(), f.file) || f.file}`);
    lines.push(`  Issue: ${f.detail}`);
    lines.push(`  Fix:   ${f.remediation}`);
    lines.push("");
  }
  return lines.join("\n");
}

const opts = parseArgs(process.argv.slice(2));
if (opts.help) {
  printHelp();
  process.exit(0);
}
if (opts.version) {
  console.log(pkg.version);
  process.exit(0);
}

let result;
try {
  result = scanPaths(opts.targets);
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(2);
}

let output;
if (opts.format === "json") {
  output = JSON.stringify(result, null, 2);
} else if (opts.format === "sarif") {
  output = JSON.stringify(toSarif(result, pkg.version), null, 2);
} else if (opts.format === "table") {
  output = formatTable(result);
} else {
  console.error(`Unsupported format: ${opts.format}`);
  process.exit(2);
}

if (opts.out) {
  fs.writeFileSync(opts.out, output + "\n", "utf8");
} else {
  console.log(output);
}

const failed = result.findings.some((f) => meetsThreshold(f.severity, opts.failOn));
process.exit(failed ? 1 : 0);
