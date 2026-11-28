import path from "node:path";
import { RULES } from "./rules.mjs";

const SARIF_LEVEL = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

export function toSarif(scanResult, version = "1.0.0") {
  const rules = Object.values(RULES).map((r) => ({
    id: r.id,
    name: r.name,
    shortDescription: { text: r.title },
    fullDescription: { text: r.description },
    helpUri: "https://github.com/cybrxprt/mcp-audit",
    help: { text: r.remediation },
    defaultConfiguration: { level: SARIF_LEVEL[r.severity] || "warning" },
    properties: {
      tags: ["security", "mcp", "ai-security"],
      "security-severity": r.severity === "critical" ? "9.5" : r.severity === "high" ? "7.8" : "5.3",
    },
  }));

  const results = scanResult.findings.map((f) => {
    const rel = path.isAbsolute(f.file) ? path.relative(process.cwd(), f.file).replace(/\\/g, "/") : f.file;
    return {
      ruleId: f.ruleId,
      level: SARIF_LEVEL[f.severity] || "warning",
      message: {
        text: `[${f.subject}] ${f.detail} Remediation: ${f.remediation}`,
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: rel || f.file },
            region: { startLine: 1 },
          },
        },
      ],
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "cybrxprt mcp-audit",
            version,
            informationUri: "https://www.cybrxprt.com/open-source",
            rules,
          },
        },
        results,
      },
    ],
  };
}
