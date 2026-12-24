const WEIGHTS = {
  info: 0,
  low: 8,
  medium: 18,
  high: 32,
  critical: 50,
};

export function scoreFindings(findings) {
  const unique = dedupe(findings);
  const score = Math.min(100, unique.reduce((sum, finding) => sum + (WEIGHTS[finding.severity] || 0), 0));
  const verdict = verdictFor(score, unique);
  return { score, verdict, findings: unique };
}

function verdictFor(score, findings) {
  if (findings.some((finding) => finding.severity === "critical") || score >= 80) {
    return { id: "malicious", label: "Likely harmful", tone: "critical" };
  }
  if (score >= 45) {
    return { id: "suspicious", label: "Suspicious", tone: "high" };
  }
  if (score >= 18) {
    return { id: "caution", label: "Needs a closer look", tone: "medium" };
  }
  if (findings.length) {
    return { id: "low", label: "Low risk notes", tone: "low" };
  }
  return { id: "clean", label: "No obvious threats", tone: "clean" };
}

function dedupe(findings) {
  const seen = new Set();
  return findings.filter((finding) => {
    const key = `${finding.id}:${finding.title}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}
