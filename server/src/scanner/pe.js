const SUSPICIOUS_IMPORTS = {
  injection: ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC", "SetThreadContext", "RtlCreateUserThread"],
  download: ["URLDownloadToFileA", "URLDownloadToFileW", "WinExec", "ShellExecuteA", "ShellExecuteW", "WinHttpOpen", "InternetOpenA", "InternetOpenUrlA"],
  persistence: ["CreateServiceA", "CreateServiceW"],
  surveillance: ["GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW"],
};

const PACKER_SECTIONS = ["upx0", "upx1", "upx2", ".aspack", ".adata", "pec1", "pec2", ".nsp0", ".nsp1", ".mpress1", ".mpress2"];

export function analyzePe(buffer) {
  const findings = [];
  const details = {};

  if (buffer.length < 64 || buffer[0] !== 0x4d || buffer[1] !== 0x5a) {
    return { details, findings };
  }

  const peOffset = buffer.readUInt32LE(0x3c);
  if (peOffset + 24 > buffer.length || buffer.toString("ascii", peOffset, peOffset + 4) !== "PE\u0000\u0000") {
    findings.push({
      id: "pe-truncated",
      severity: "medium",
      title: "Incomplete or invalid PE header",
      detail: "The file starts like a Windows executable, but the PE header is missing or truncated.",
    });
    return { details, findings };
  }

  const machine = buffer.readUInt16LE(peOffset + 4);
  const sectionCount = buffer.readUInt16LE(peOffset + 6);
  const optionalSize = buffer.readUInt16LE(peOffset + 20);
  const characteristics = buffer.readUInt16LE(peOffset + 22);
  const optionalOffset = peOffset + 24;
  const magic = optionalSize >= 2 && optionalOffset + 2 <= buffer.length ? buffer.readUInt16LE(optionalOffset) : 0;
  const isDll = Boolean(characteristics & 0x2000);
  const is64 = magic === 0x20b;

  details.machine = machineName(machine);
  details.kind = isDll ? "DLL" : "EXE";
  details.bits = is64 ? 64 : magic === 0x10b ? 32 : null;
  details.sectionCount = sectionCount;

  const sections = readSections(buffer, optionalOffset + optionalSize, sectionCount);
  details.sections = sections.map((section) => ({
    name: section.name,
    entropy: Number(section.entropy.toFixed(2)),
    rawSize: section.rawSize,
  }));

  const packedNames = sections.filter((section) => PACKER_SECTIONS.includes(section.name.toLowerCase()));
  if (packedNames.length) {
    findings.push({
      id: "pe-packer-sections",
      severity: "high",
      title: "Executable sections match a known packer",
      detail: `Section names ${packedNames.map((section) => section.name).join(", ")} are commonly used by packers that hide the original code.`,
    });
  }

  const highEntropySections = sections.filter((section) => section.rawSize > 512 && section.entropy >= 7.2);
  if (highEntropySections.length) {
    findings.push({
      id: "pe-high-entropy-sections",
      severity: "medium",
      title: "Executable contains high-entropy sections",
      detail: `${highEntropySections.map((section) => `${section.name} (${section.entropy.toFixed(2)})`).join(", ")} look compressed or encrypted.`,
    });
  }

  if (sectionCount === 0 || sectionCount > 20) {
    findings.push({
      id: "pe-unusual-sections",
      severity: "medium",
      title: "Unusual number of PE sections",
      detail: `This executable reports ${sectionCount} sections, which is outside the usual range.`,
    });
  }

  const imports = readImports(buffer, sections, optionalOffset, magic);
  details.imports = imports.slice(0, 40);
  details.importCount = imports.length;

  const importHits = {};
  for (const [group, names] of Object.entries(SUSPICIOUS_IMPORTS)) {
    const hits = names.filter((name) => imports.includes(name));
    if (hits.length) importHits[group] = hits;
  }
  details.suspiciousImports = importHits;

  if (importHits.injection?.length) {
    findings.push({
      id: "pe-injection-imports",
      severity: "high",
      title: "Imports APIs used for process injection",
      detail: `Found ${importHits.injection.join(", ")}. These APIs are also used by some legitimate tools, but they are a common malware trait.`,
    });
  }
  if (importHits.download?.length) {
    findings.push({
      id: "pe-download-imports",
      severity: "medium",
      title: "Imports APIs that can download or launch other programs",
      detail: `Found ${importHits.download.join(", ")}.`,
    });
  }
  if (importHits.surveillance?.length) {
    findings.push({
      id: "pe-surveillance-imports",
      severity: "medium",
      title: "Imports APIs used to monitor keyboard or window activity",
      detail: `Found ${importHits.surveillance.join(", ")}.`,
    });
  }
  if (imports.length > 0 && imports.length <= 5 && highEntropySections.length) {
    findings.push({
      id: "pe-few-imports-packed",
      severity: "high",
      title: "Packed-looking executable with very few imports",
      detail: "A short import table plus high-entropy sections often means the real code is unpacked at runtime.",
    });
  }

  const lastSection = sections.at(-1);
  if (lastSection) {
    const end = lastSection.rawOffset + lastSection.rawSize;
    if (end > 0 && buffer.length - end > 4096) {
      details.overlayBytes = buffer.length - end;
      findings.push({
        id: "pe-overlay",
        severity: "low",
        title: "Executable has overlay data after the last section",
        detail: `${details.overlayBytes} extra bytes sit after the mapped sections. Installers do this too, but so do some droppers.`,
      });
    }
  }

  return { details, findings };
}

function readSections(buffer, offset, count) {
  const sections = [];
  for (let i = 0; i < count; i += 1) {
    const start = offset + i * 40;
    if (start + 40 > buffer.length) break;
    const name = buffer.subarray(start, start + 8).toString("ascii").replace(/\0+$/, "");
    const rawSize = buffer.readUInt32LE(start + 16);
    const rawOffset = buffer.readUInt32LE(start + 20);
    const slice = rawOffset < buffer.length ? buffer.subarray(rawOffset, Math.min(buffer.length, rawOffset + rawSize)) : Buffer.alloc(0);
    sections.push({
      name: name || `section_${i}`,
      virtualSize: buffer.readUInt32LE(start + 8),
      virtualAddress: buffer.readUInt32LE(start + 12),
      rawSize,
      rawOffset,
      entropy: slice.length ? entropyOf(slice) : 0,
    });
  }
  return sections;
}

function readImports(buffer, sections, optionalOffset, magic) {
  const imports = [];
  const dataDirOffset = magic === 0x20b ? optionalOffset + 112 : optionalOffset + 96;
  if (dataDirOffset + 16 > buffer.length) return imports;

  const importRva = buffer.readUInt32LE(dataDirOffset + 8);
  if (!importRva) return imports;

  let descriptorOffset = rvaToOffset(importRva, sections);
  if (descriptorOffset == null) return imports;

  for (let i = 0; i < 128; i += 1) {
    if (descriptorOffset + 20 > buffer.length) break;
    const originalThunk = buffer.readUInt32LE(descriptorOffset);
    const nameRva = buffer.readUInt32LE(descriptorOffset + 12);
    const firstThunk = buffer.readUInt32LE(descriptorOffset + 16);
    if (!originalThunk && !nameRva && !firstThunk) break;

    const thunkRva = originalThunk || firstThunk;
    let thunkOffset = rvaToOffset(thunkRva, sections);
    const thunkSize = magic === 0x20b ? 8 : 4;
    if (thunkOffset != null) {
      for (let t = 0; t < 256; t += 1) {
        if (thunkOffset + thunkSize > buffer.length) break;
        const value = thunkSize === 8 ? buffer.readBigUInt64LE(thunkOffset) : BigInt(buffer.readUInt32LE(thunkOffset));
        if (value === 0n) break;
        const ordinalFlag = thunkSize === 8 ? 0x8000000000000000n : 0x80000000n;
        if ((value & ordinalFlag) === 0n) {
          const nameOffset = rvaToOffset(Number(value), sections);
          if (nameOffset != null && nameOffset + 2 < buffer.length) {
            const name = readCString(buffer, nameOffset + 2);
            if (name) imports.push(name);
          }
        }
        thunkOffset += thunkSize;
      }
    }
    descriptorOffset += 20;
  }

  return [...new Set(imports)];
}

function rvaToOffset(rva, sections) {
  for (const section of sections) {
    const size = Math.max(section.virtualSize, section.rawSize);
    if (rva >= section.virtualAddress && rva < section.virtualAddress + size) {
      return section.rawOffset + (rva - section.virtualAddress);
    }
  }
  return null;
}

function readCString(buffer, offset) {
  let end = offset;
  while (end < buffer.length && buffer[end] !== 0 && end - offset < 128) end += 1;
  return buffer.subarray(offset, end).toString("ascii");
}

function machineName(machine) {
  return { 0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64" }[machine] || `0x${machine.toString(16)}`;
}

function entropyOf(buffer) {
  if (!buffer.length) return 0;
  const counts = new Uint32Array(256);
  for (const byte of buffer) counts[byte] += 1;
  let entropy = 0;
  for (const count of counts) {
    if (!count) continue;
    const p = count / buffer.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}
