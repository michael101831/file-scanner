import { inflateRawSync } from "node:zlib";

const EXECUTABLE_IN_ARCHIVE = /\.(exe|dll|scr|com|bat|cmd|ps1|vbs|js|jse|hta|msi|lnk|iso|jar|apk)$/i;

export function listZipEntries(buffer) {
  const eocd = findEocd(buffer);
  if (!eocd) return [];

  const entries = [];
  let offset = eocd.centralOffset;
  for (let i = 0; i < eocd.entryCount; i += 1) {
    if (offset + 46 > buffer.length) break;
    if (buffer.readUInt32LE(offset) !== 0x02014b50) break;

    const method = buffer.readUInt16LE(offset + 10);
    const compressedSize = buffer.readUInt32LE(offset + 20);
    const uncompressedSize = buffer.readUInt32LE(offset + 24);
    const nameLength = buffer.readUInt16LE(offset + 28);
    const extraLength = buffer.readUInt16LE(offset + 30);
    const commentLength = buffer.readUInt16LE(offset + 32);
    const localOffset = buffer.readUInt32LE(offset + 42);
    const name = buffer.subarray(offset + 46, offset + 46 + nameLength).toString("utf8");

    entries.push({ name, method, compressedSize, uncompressedSize, localOffset });
    offset += 46 + nameLength + extraLength + commentLength;
  }
  return entries;
}

export function extractZipEntry(buffer, entry, maxBytes = 512 * 1024) {
  const local = entry.localOffset;
  if (local + 30 > buffer.length || buffer.readUInt32LE(local) !== 0x04034b50) return null;
  const nameLength = buffer.readUInt16LE(local + 26);
  const extraLength = buffer.readUInt16LE(local + 28);
  const dataStart = local + 30 + nameLength + extraLength;
  const dataEnd = dataStart + entry.compressedSize;
  if (dataEnd > buffer.length || entry.uncompressedSize > maxBytes) return null;

  const compressed = buffer.subarray(dataStart, dataEnd);
  try {
    if (entry.method === 0) return compressed.subarray(0, maxBytes);
    if (entry.method === 8) return inflateRawSync(compressed, { maxOutputLength: maxBytes });
  } catch {
    return null;
  }
  return null;
}

export function analyzeArchive(buffer, identified) {
  const findings = [];
  if (identified.type !== "zip") {
    if (["rar", "7z", "gzip", "cab", "iso"].includes(identified.type)) {
      findings.push({
        id: "archive-uninspected",
        severity: "low",
        title: `${identified.label} contents were not fully unpacked`,
        detail: "DropCheck lists ZIP-family archives in detail. Other archive formats are identified, but their inner files are not extracted in this version.",
      });
    }
    return { details: { entries: [] }, findings, entries: [] };
  }

  const entries = listZipEntries(buffer);
  const names = entries.map((entry) => entry.name);
  const details = {
    entryCount: entries.length,
    entries: names.slice(0, 80),
  };

  if (!entries.length) {
    findings.push({
      id: "zip-unreadable",
      severity: "medium",
      title: "ZIP archive could not be listed",
      detail: "The file looks like a ZIP, but the central directory could not be read.",
    });
    return { details, findings, entries };
  }

  const executables = names.filter((name) => EXECUTABLE_IN_ARCHIVE.test(name));
  if (executables.length) {
    findings.push({
      id: "zip-executables",
      severity: "high",
      title: "Archive contains executable or script files",
      detail: executables.slice(0, 8).join(", "),
    });
  }

  const traversal = names.filter((name) => name.includes("..") || name.startsWith("/") || /^[a-zA-Z]:[\\/]/.test(name));
  if (traversal.length) {
    findings.push({
      id: "zip-path-traversal",
      severity: "high",
      title: "Archive entries try to escape the extract folder",
      detail: traversal.slice(0, 6).join(", "),
    });
  }

  const nested = names.filter((name) => /\.(zip|rar|7z|iso)$/i.test(name));
  if (nested.length) {
    findings.push({
      id: "zip-nested-archive",
      severity: "low",
      title: "Archive contains another archive",
      detail: nested.slice(0, 6).join(", "),
    });
  }

  const disguised = names.filter((name) => /\.(pdf|docx?|xlsx?|jpg|png|txt)\.(exe|scr|js|vbs|ps1)$/i.test(name));
  if (disguised.length) {
    findings.push({
      id: "zip-double-extension",
      severity: "high",
      title: "Archive contains double-extension files",
      detail: disguised.slice(0, 6).join(", "),
    });
  }

  return { details, findings, entries };
}

function findEocd(buffer) {
  const min = Math.max(0, buffer.length - 22 - 65535);
  for (let i = buffer.length - 22; i >= min; i -= 1) {
    if (buffer.readUInt32LE(i) === 0x06054b50) {
      return {
        entryCount: buffer.readUInt16LE(i + 10),
        centralOffset: buffer.readUInt32LE(i + 16),
      };
    }
  }
  return null;
}
