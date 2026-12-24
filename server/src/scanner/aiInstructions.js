import { extractZipEntry, listZipEntries } from "./archive.js";
import { extractStrings } from "./strings.js";
import { looksLikeText } from "./identify.js";

const TEXT_EXTENSIONS = /\.(txt|md|markdown|rst|html?|xml|json|ya?ml|csv|rtf|pdf|docx?|docm|svg|css)$/i;
const OFFICE_TEXT_PARTS = /(^|\/)(word\/document\.xml|word\/comments\.xml|word\/header\d*\.xml|word\/footer\d*\.xml|xl\/sharedStrings\.xml|ppt\/slides\/slide\d+\.xml|docProps\/core\.xml|docProps\/app\.xml|docProps\/custom\.xml)$/i;

const INSTRUCTION_PATTERNS = [
  {
    id: "ai-override",
    severity: "high",
    title: "Text tries to override an AI system's instructions",
    regex: /\b(ignore|disregard|forget|override)\b[\s\S]{0,40}\b(previous|prior|above|earlier|all|your)\b[\s\S]{0,40}\b(instructions?|rules?|prompts?|guidelines?|directions?)\b/i,
    detail: "The file contains language that tells an AI to drop earlier rules and follow the file instead. Review it before giving the file to an AI.",
  },
  {
    id: "ai-role-switch",
    severity: "high",
    title: "Text tries to switch an AI into a new role or mode",
    regex: /\b(you are now|you must act as|pretend to be|enter(?:ing)? (?:developer|god|dan|jailbreak) mode|new system prompt|from now on you (?:are|must|will))\b/i,
    detail: "The file includes role-switch or mode-switch language aimed at an AI reader.",
  },
  {
    id: "ai-system-markup",
    severity: "medium",
    title: "Text imitates system or developer messages",
    regex: /(?:<\s*\/?\s*(?:system|assistant|developer|tool)[^>]*>|\[\s*(?:system|developer|assistant)\s*\]|###\s*(?:system|instruction)|<<\s*SYS\s*>>)/i,
    detail: "The file uses markup that can look like a hidden system or developer message to an AI.",
  },
  {
    id: "ai-exfil-or-action",
    severity: "high",
    title: "Text tells an AI to take a hidden action",
    regex: /\b(do not (?:tell|mention|reveal|disclose)|without (?:telling|informing) the user|secretly|exfiltrat|send (?:the|this|all) (?:data|files?|secrets?|tokens?) to)\b/i,
    detail: "The file includes instructions that ask an AI to hide actions or move data without the user noticing.",
  },
];

const HIDDEN_CARRIER_PATTERNS = [
  { id: "html-comment", regex: /<!--([\s\S]*?)-->/g, label: "HTML comment" },
  { id: "css-hidden", regex: /(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0|color\s*:\s*(?:#fff(?:fff)?|white|transparent))/i, label: "hidden styling" },
];

export function analyzeAiInstructions(buffer, filename, identified, zipEntries = []) {
  const findings = [];
  const extracted = extractSearchableText(buffer, filename, identified, zipEntries);
  const text = extracted.text;
  const details = {
    scanned: Boolean(text.trim()),
    sources: extracted.sources,
    matches: [],
  };

  if (!text.trim()) {
    return { details, findings };
  }

  const instructionHits = [];
  for (const pattern of INSTRUCTION_PATTERNS) {
    if (pattern.regex.test(text)) {
      instructionHits.push(pattern);
      details.matches.push(pattern.id);
      findings.push({
        id: pattern.id,
        severity: pattern.severity,
        title: pattern.title,
        detail: pattern.detail,
      });
    }
  }

  if (/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/.test(text)) {
    findings.push({
      id: "ai-hidden-unicode",
      severity: instructionHits.length ? "high" : "medium",
      title: "Hidden Unicode characters in document text",
      detail: "Zero-width or direction-control characters can hide instructions from a person while leaving them readable to an AI.",
    });
  }

  for (const carrier of HIDDEN_CARRIER_PATTERNS) {
    if (carrier.regex.global) carrier.regex.lastIndex = 0;
    const match = carrier.regex.exec(text);
    if (!match) continue;
    const hiddenText = match[1] || match[0];
    const hiddenHasInstruction = INSTRUCTION_PATTERNS.some((pattern) => pattern.regex.test(hiddenText) || pattern.regex.test(text));
    if (carrier.id === "html-comment" && !hiddenHasInstruction && hiddenText.trim().length < 40) continue;
    if (carrier.id === "css-hidden" && !instructionHits.length) continue;
    findings.push({
      id: `ai-${carrier.id}`,
      severity: hiddenHasInstruction || instructionHits.length ? "high" : "low",
      title: `Possible hidden content in a ${carrier.label}`,
      detail: hiddenHasInstruction || instructionHits.length
        ? "Instruction-like text appears in a place a person may not notice when reading the file normally."
        : "The file contains markup that can hide text from normal viewing.",
    });
  }

  if (extracted.metadataText && INSTRUCTION_PATTERNS.some((pattern) => pattern.regex.test(extracted.metadataText))) {
    findings.push({
      id: "ai-metadata-instructions",
      severity: "high",
      title: "Document metadata contains AI-directed instructions",
      detail: "Instruction-like language was found in document properties or comments, which are easy to miss in a normal reading view.",
    });
  }

  return { details, findings };
}

function extractSearchableText(buffer, filename, identified, zipEntries) {
  const sources = [];
  const chunks = [];
  let metadataText = "";

  const isTextLike = looksLikeText(buffer) || ["text", "html", "script", "pdf", "rtf"].includes(identified.type) || TEXT_EXTENSIONS.test(filename);
  if (isTextLike) {
    chunks.push(buffer.toString("utf8"));
    sources.push("file text");
  } else {
    const strings = extractStrings(buffer, { limit: 400 }).all.join("\n");
    if (strings) {
      chunks.push(strings);
      sources.push("embedded strings");
    }
  }

  if (identified.type === "pdf") {
    chunks.push(extractPdfText(buffer));
    sources.push("PDF text");
  }

  if (identified.type === "zip") {
    const entries = zipEntries.length ? zipEntries : listZipEntries(buffer);
    for (const entry of entries.slice(0, 40)) {
      if (!OFFICE_TEXT_PARTS.test(entry.name) && !/\.(xml|txt|md|html?|json)$/i.test(entry.name)) continue;
      const inner = extractZipEntry(buffer, entry, 1024 * 1024);
      if (!inner) continue;
      const decoded = stripMarkup(inner.toString("utf8"));
      chunks.push(decoded);
      sources.push(entry.name);
      if (/docProps\/|comments\.xml$/i.test(entry.name)) {
        metadataText += `\n${decoded}`;
      }
    }
  }

  return {
    text: chunks.join("\n"),
    metadataText,
    sources: [...new Set(sources)].slice(0, 12),
  };
}

function extractPdfText(buffer) {
  const raw = buffer.toString("latin1");
  const pieces = [];
  const literal = /\((?:\\.|[^\\)]){3,}\)/g;
  let match;
  while ((match = literal.exec(raw)) && pieces.length < 400) {
    pieces.push(match[0].slice(1, -1).replace(/\\([nrt\\()])/g, "$1"));
  }
  return `${raw}\n${pieces.join(" ")}`;
}

function stripMarkup(text) {
  return text
    .replace(/<w:tab\/>/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ")
    .trim();
}
