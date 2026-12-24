const SIGNATURES = [
  { type: "pe", label: "Windows executable", mime: "application/vnd.microsoft.portable-executable", test: (b) => b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a },
  { type: "elf", label: "Linux ELF binary", mime: "application/x-elf", test: (b) => startsWith(b, [0x7f, 0x45, 0x4c, 0x46]) },
  { type: "macho", label: "macOS Mach-O binary", mime: "application/x-mach-binary", test: isMachO },
  { type: "pdf", label: "PDF document", mime: "application/pdf", test: (b) => startsWithAscii(b, "%PDF") },
  { type: "zip", label: "ZIP archive", mime: "application/zip", test: (b) => startsWith(b, [0x50, 0x4b, 0x03, 0x04]) || startsWith(b, [0x50, 0x4b, 0x05, 0x06]) },
  { type: "ole", label: "OLE compound document", mime: "application/x-ole-storage", test: (b) => startsWith(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) },
  { type: "rar", label: "RAR archive", mime: "application/vnd.rar", test: (b) => startsWithAscii(b, "Rar!") },
  { type: "7z", label: "7-Zip archive", mime: "application/x-7z-compressed", test: (b) => startsWith(b, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) },
  { type: "gzip", label: "GZIP archive", mime: "application/gzip", test: (b) => startsWith(b, [0x1f, 0x8b]) },
  { type: "cab", label: "CAB archive", mime: "application/vnd.ms-cab-compressed", test: (b) => startsWithAscii(b, "MSCF") },
  { type: "rtf", label: "RTF document", mime: "application/rtf", test: (b) => startsWithAscii(b, "{\\rtf") },
  { type: "png", label: "PNG image", mime: "image/png", test: (b) => startsWith(b, [0x89, 0x50, 0x4e, 0x47]) },
  { type: "jpeg", label: "JPEG image", mime: "image/jpeg", test: (b) => startsWith(b, [0xff, 0xd8, 0xff]) },
  { type: "gif", label: "GIF image", mime: "image/gif", test: (b) => startsWithAscii(b, "GIF8") },
  { type: "webp", label: "WebP image", mime: "image/webp", test: (b) => b.length >= 12 && startsWithAscii(b, "RIFF") && b.subarray(8, 12).toString("ascii") === "WEBP" },
  { type: "lnk", label: "Windows shortcut", mime: "application/x-ms-shortcut", test: (b) => startsWith(b, [0x4c, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00]) },
  { type: "iso", label: "ISO disk image", mime: "application/x-iso9660-image", test: isIso },
  { type: "wasm", label: "WebAssembly module", mime: "application/wasm", test: (b) => startsWith(b, [0x00, 0x61, 0x73, 0x6d]) },
  { type: "class", label: "Java class file", mime: "application/java-vm", test: (b) => startsWith(b, [0xca, 0xfe, 0xba, 0xbe]) },
];

const EXTENSION_TYPES = {
  exe: ["pe"],
  dll: ["pe"],
  sys: ["pe"],
  scr: ["pe"],
  com: ["pe"],
  cpl: ["pe"],
  ocx: ["pe"],
  msi: ["ole"],
  elf: ["elf"],
  so: ["elf"],
  dylib: ["macho"],
  pdf: ["pdf"],
  zip: ["zip"],
  jar: ["zip"],
  apk: ["zip"],
  docx: ["zip"],
  xlsx: ["zip"],
  pptx: ["zip"],
  docm: ["zip"],
  xlsm: ["zip"],
  pptm: ["zip"],
  doc: ["ole"],
  xls: ["ole"],
  ppt: ["ole"],
  rar: ["rar"],
  "7z": ["7z"],
  gz: ["gzip"],
  tgz: ["gzip"],
  cab: ["cab"],
  rtf: ["rtf"],
  png: ["png"],
  jpg: ["jpeg"],
  jpeg: ["jpeg"],
  gif: ["gif"],
  webp: ["webp"],
  lnk: ["lnk"],
  iso: ["iso"],
  wasm: ["wasm"],
  class: ["class"],
};

const EXECUTABLE_EXTENSIONS = new Set([
  "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "msi", "bat", "cmd",
  "ps1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "apk",
  "lnk", "iso", "img", "reg", "pif", "gadget", "msp", "msc",
]);

const DOCUMENT_EXTENSIONS = new Set([
  "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx",
  "pptm", "rtf", "txt", "csv", "jpg", "jpeg", "png", "gif", "webp",
]);

function startsWith(buffer, bytes) {
  if (buffer.length < bytes.length) return false;
  return bytes.every((value, index) => buffer[index] === value);
}

function startsWithAscii(buffer, text) {
  if (buffer.length < text.length) return false;
  return buffer.subarray(0, text.length).toString("latin1") === text;
}

function isMachO(buffer) {
  if (buffer.length < 4) return false;
  const magic = buffer.readUInt32BE(0);
  return [0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca].includes(magic);
}

function isIso(buffer) {
  if (buffer.length < 0x8006) return false;
  return buffer.subarray(0x8001, 0x8006).toString("ascii") === "CD001";
}

export function identifyBuffer(buffer) {
  const match = SIGNATURES.find((signature) => signature.test(buffer));
  if (match) {
    return { type: match.type, label: match.label, mime: match.mime, source: "magic" };
  }

  if (looksLikeText(buffer)) {
    const text = buffer.subarray(0, Math.min(buffer.length, 256)).toString("utf8");
    if (text.startsWith("#!")) {
      return { type: "script", label: "Script with shebang", mime: "text/plain", source: "content" };
    }
    if (/^\s*<(!DOCTYPE html|html|script)/i.test(text)) {
      return { type: "html", label: "HTML document", mime: "text/html", source: "content" };
    }
    return { type: "text", label: "Text or script", mime: "text/plain", source: "content" };
  }

  return { type: "unknown", label: "Unknown binary", mime: "application/octet-stream", source: "unknown" };
}

export function looksLikeText(buffer) {
  if (!buffer.length) return true;
  const sample = buffer.subarray(0, Math.min(buffer.length, 2048));
  let suspicious = 0;
  for (const byte of sample) {
    if (byte === 0) return false;
    if (byte < 9 || (byte > 13 && byte < 32)) suspicious += 1;
  }
  return suspicious / sample.length < 0.05;
}

export function extensionOf(filename) {
  const base = filename.split(/[/\\]/).pop() || filename;
  const parts = base.toLowerCase().split(".");
  return parts.length > 1 ? parts.at(-1) : "";
}

export function analyzeFilename(filename, identified) {
  const findings = [];
  const base = filename.split(/[/\\]/).pop() || filename;
  const lower = base.toLowerCase();
  const extension = extensionOf(base);
  const expected = EXTENSION_TYPES[extension];

  if (base.includes("\u202e") || /[\u202a-\u202e\u2066-\u2069]/.test(base)) {
    findings.push({
      id: "rtl-override",
      severity: "high",
      title: "Filename uses a right-to-left override",
      detail: "The name contains Unicode direction characters that can hide the real extension, a common disguise for executables.",
    });
  }

  if (/\.(pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif)\.(exe|scr|bat|cmd|com|pif|js|jse|vbs|vbe|ps1|msi|dll|hta|lnk)$/i.test(lower)) {
    findings.push({
      id: "double-extension",
      severity: "high",
      title: "Double extension looks like a document or image",
      detail: `"${base}" ends with an executable suffix after a familiar document or image extension.`,
    });
  }

  if (/\s+\.(exe|scr|bat|cmd|js|vbs|ps1)$/i.test(base) || /\.(exe|scr)\s+$/i.test(base)) {
    findings.push({
      id: "padded-extension",
      severity: "medium",
      title: "Filename padding around the extension",
      detail: "Extra spaces near the extension can hide the true file type in some file listings.",
    });
  }

  if (expected && identified.type !== "unknown" && identified.type !== "text" && !expected.includes(identified.type)) {
    const zipOffice = identified.type === "zip" && ["docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "jar", "apk"].includes(extension);
    if (!zipOffice) {
      findings.push({
        id: "type-mismatch",
        severity: EXECUTABLE_EXTENSIONS.has(extension) || ["pe", "elf", "macho"].includes(identified.type) ? "high" : "medium",
        title: "File contents do not match the extension",
        detail: `The name ends in .${extension}, but the bytes look like a ${identified.label}.`,
      });
    }
  }

  if (DOCUMENT_EXTENSIONS.has(extension) && ["pe", "elf", "macho", "lnk"].includes(identified.type)) {
    findings.push({
      id: "disguised-executable",
      severity: "critical",
      title: "Executable disguised as a document or image",
      detail: `This file is named like a ${extension.toUpperCase()} but its contents are a ${identified.label}.`,
    });
  }

  return { extension, findings, executableExtension: EXECUTABLE_EXTENSIONS.has(extension) };
}
