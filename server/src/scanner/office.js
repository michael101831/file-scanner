export function analyzeOffice(buffer, identified, zipEntries = []) {
  const findings = [];
  const details = { macros: false, ole: identified.type === "ole" };
  const names = zipEntries.map((entry) => entry.name.toLowerCase());
  const latin1 = buffer.toString("latin1");

  const macroEntry = names.find((name) => name.endsWith("vbaproject.bin") || name.includes("macros/") || name.endsWith("vbaproject"));
  const oleMacro = /_vba_project|vba_project|macros/i.test(latin1) && identified.type === "ole";

  if (macroEntry || oleMacro) {
    details.macros = true;
    findings.push({
      id: "office-macros",
      severity: "high",
      title: "Office document contains macros",
      detail: macroEntry
        ? `Found ${macroEntry}. Macros can run code when the document is opened.`
        : "The OLE document contains VBA project markers. Macros can run code when the document is opened.",
    });
  }

  if (names.some((name) => name.endsWith(".exe") || name.endsWith(".dll") || name.endsWith(".js") || name.endsWith(".vbs"))) {
    findings.push({
      id: "office-embedded-executable",
      severity: "high",
      title: "Office package contains an executable or script",
      detail: "The document archive includes a file type that can run code.",
    });
  }

  return { details, findings };
}
