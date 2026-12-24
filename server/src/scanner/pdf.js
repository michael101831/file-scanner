export function analyzePdf(buffer) {
  const findings = [];
  const text = buffer.toString("latin1");
  const details = {
    javascript: /\/JavaScript|\/JS[\s\/]/i.test(text),
    openAction: /\/OpenAction/i.test(text),
    launch: /\/Launch/i.test(text),
    embeddedFile: /\/EmbeddedFile/i.test(text),
    uri: /\/URI/i.test(text),
    encrypted: /\/Encrypt/i.test(text),
  };

  if (details.javascript) {
    findings.push({
      id: "pdf-javascript",
      severity: details.openAction ? "high" : "medium",
      title: "PDF contains JavaScript",
      detail: details.openAction
        ? "The document includes JavaScript and an OpenAction, so code may run as soon as the file is opened."
        : "The document includes JavaScript. Many legitimate PDFs do not need this.",
    });
  }

  if (details.launch) {
    findings.push({
      id: "pdf-launch",
      severity: "high",
      title: "PDF can launch an external program",
      detail: "A /Launch action can start another file or command when the document is opened or clicked.",
    });
  }

  if (details.embeddedFile) {
    findings.push({
      id: "pdf-embedded",
      severity: "medium",
      title: "PDF contains an embedded file",
      detail: "Embedded files can be legitimate attachments, but they are also used to smuggle executables or scripts.",
    });
  }

  if (details.encrypted) {
    findings.push({
      id: "pdf-encrypted",
      severity: "low",
      title: "PDF is encrypted",
      detail: "Encryption can hide document contents from inspection.",
    });
  }

  return { details, findings };
}
