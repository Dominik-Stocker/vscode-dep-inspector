import fetch from "node-fetch";

const OSV_API = "https://api.osv.dev/v1";

export interface OsvVulnerability {
  id: string;
  summary: string;
  severity: string;
  score: number;
  references: string[];
  fixedVersion?: string;
}

export async function queryOsv(
  name: string,
  version: string,
  ecosystem: string
): Promise<OsvVulnerability[]> {
  try {
    const resp = await fetch(`${OSV_API}/query`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        package: { name, ecosystem },
        version,
      }),
    });

    if (!resp.ok) return [];
    const data = await resp.json();

    return (data.vulns || []).map((v: any) => ({
      id: v.id,
      summary: v.summary || "No description",
      severity: extractSeverity(v),
      score: extractScore(v),
      references: (v.references || []).slice(0, 3).map((r: any) => r.url),
      fixedVersion: extractFixedVersion(v, ecosystem),
    }));
  } catch {
    return [];
  }
}

function extractSeverity(vuln: any): string {
  for (const s of vuln.severity || []) {
    if (s.type === "CVSS_V3") {
      const score = parseFloat(s.score || "0");
      if (score >= 9) return "CRITICAL";
      if (score >= 7) return "HIGH";
      if (score >= 4) return "MEDIUM";
      return "LOW";
    }
  }
  return "UNKNOWN";
}

function extractScore(vuln: any): number {
  for (const s of vuln.severity || []) {
    if (s.type === "CVSS_V3") return parseFloat(s.score || "0");
  }
  return 0;
}

function extractFixedVersion(vuln: any, ecosystem: string): string | undefined {
  for (const affected of vuln.affected || []) {
    if (affected.package?.ecosystem === ecosystem) {
      for (const range of affected.ranges || []) {
        for (const event of range.events || []) {
          if (event.fixed) return event.fixed;
        }
      }
    }
  }
  return undefined;
}
