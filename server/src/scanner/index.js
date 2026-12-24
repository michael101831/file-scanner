import { hashBuffer } from "./hashes.js";
import { shannonEntropy } from "./entropy.js";
import { analyzeFilename, identifyBuffer } from "./identify.js";
import { analyzePe } from "./pe.js";
import { analyzePdf } from "./pdf.js";
import { analyzeOffice } from "./office.js";
import { analyzeScript } from "./scripts.js";
import { analyzeArchive, extractZipEntry } from "./archive.js";
import { analyzeAiInstructions } from "./aiInstructions.js";
import { scoreFindings } from "./score.js";
import { extractStrings } from "./strings.js";

const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

export function scanBuffer(buffer, filename = "upload.bin") {
  const started = Date.now();
  const findings = [];
  const identified = identifyBuffer(buffer);
  const hashes = hashBuffer(buffer);
  const entropy = shannonEntropy(buffer);
  const nameAnalysis = analyzeFilename(filename, identified);
  findings.push(...nameAnalysis.findings);

  if (buffer.includes(EICAR)) {
    findings.push({
      id: "eicar",
      severity: "critical",
      title: "EICAR antivirus test file detected",
      detail: "This is the standard harmless test string used to confirm that a scanner is working. Treat the detection as a successful test, not a real infection.",
    });
  }

  if (!buffer.length) {
    findings.push({
      id: "empty-file",
      severity: "info",
      title: "File is empty",
      detail: "There is no content to inspect.",
    });
  }

  if (entropy >= 7.5 && buffer.length > 1024 && !["jpeg", "png", "gif", "webp", "zip", "gzip", "7z", "rar"].includes(identified.type)) {
    findings.push({
      id: "high-entropy",
      severity: identified.type === "pe" ? "medium" : "low",
      title: "File contents look packed or encrypted",
      detail: `Shannon entropy is ${entropy.toFixed(2)} / 8. Random-looking data can hide compressed or encrypted payloads.`,
    });
  }

  const archive = analyzeArchive(buffer, identified);
  findings.push(...archive.findings);

  let pe = null;
  if (identified.type === "pe") {
    pe = analyzePe(buffer);
    findings.push(...pe.findings);
  }

  let pdf = null;
  if (identified.type === "pdf") {
    pdf = analyzePdf(buffer);
    findings.push(...pdf.findings);
  }

  const officeLike = ["ole", "zip"].includes(identified.type) && /\.(docx?|docm|xlsx?|xlsm|pptx?|pptm|msi)$/i.test(filename);
  let office = null;
  if (officeLike || identified.type === "ole") {
    office = analyzeOffice(buffer, identified, archive.entries);
    findings.push(...office.findings);
  }

  const script = analyzeScript(buffer, filename, identified);
  findings.push(...script.findings);

  const ai = analyzeAiInstructions(buffer, filename, identified, archive.entries);
  findings.push(...ai.findings);

  if (identified.type === "zip") {
    for (const entry of archive.entries.slice(0, 25)) {
      if (!/\.(js|vbs|ps1|bat|cmd|hta|txt|html|md)$/i.test(entry.name)) continue;
      const inner = extractZipEntry(buffer, entry);
      if (!inner) continue;
      const innerIdentified = identifyBuffer(inner);
      const innerScan = analyzeScript(inner, entry.name, innerIdentified);
      const innerAi = analyzeAiInstructions(inner, entry.name, innerIdentified);
      for (const finding of [...innerScan.findings, ...innerAi.findings]) {
        findings.push({
          ...finding,
          id: `${finding.id}:${entry.name}`,
          title: `${finding.title} in ${entry.name}`,
        });
      }
    }
  }

  if (identified.type === "lnk") {
    findings.push({
      id: "lnk-file",
      severity: "medium",
      title: "Windows shortcut file",
      detail: "Shortcut files can point at hidden commands. Open them only if you trust the source.",
    });
  }

  const strings = extractStrings(buffer, { limit: 200 });
  const scored = scoreFindings(findings);

  return {
    kind: "file",
    filename,
    size: buffer.length,
    hashes,
    entropy: Number(entropy.toFixed(3)),
    identified,
    extension: nameAnalysis.extension,
    pe: pe?.details || null,
    pdf: pdf?.details || null,
    office: office?.details || null,
    archive: archive.details,
    script: script.details,
    ai: ai.details,
    stringsPreview: strings.ascii.slice(0, 12),
    findings: scored.findings,
    score: scored.score,
    verdict: scored.verdict,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    disclaimer: "Heuristic scan only. This is not a substitute for antivirus software.",
  };
}

export { EICAR };
