const SCRIPT_EXTENSIONS = new Set(["js", "jse", "vbs", "vbe", "ps1", "psm1", "bat", "cmd", "wsf", "wsh", "hta", "py", "sh", "php"]);

const PATTERNS = [
  { id: "script-eval", severity: "medium", title: "Dynamic code execution", regex: /\b(eval|Function|Execute(?:Global)?|Invoke-Expression|iex)\b/i, detail: "The file builds or evaluates code at runtime, which is common in obfuscated scripts." },
  { id: "script-encoded", severity: "high", title: "Encoded command or payload", regex: /(?:-enc(?:odedcommand)?\b|FromBase64String|atob\(|base64_decode|powershell(?:\.exe)?\s+-[eE])/i, detail: "The script decodes a hidden command or payload before running it." },
  { id: "script-download", severity: "high", title: "Downloads remote content", regex: /(?:DownloadString|DownloadFile|URLDownloadToFile|Invoke-WebRequest|wget\s+|curl\s+|XMLHTTP|WinHttp)/i, detail: "The script can fetch another file or payload from the network." },
  { id: "script-shell", severity: "medium", title: "Launches a shell or process", regex: /(?:WScript\.Shell|ShellExecute|cmd\.exe|Start-Process|child_process|Runtime\.getRuntime\(\)\.exec)/i, detail: "The script starts another program or command interpreter." },
  { id: "script-unescape", severity: "medium", title: "Heavy string escaping or character codes", regex: /(?:unescape\(|fromCharCode|chr\(\d+\)\s*&|\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2})/i, detail: "Long escaped sequences are often used to hide the real script body." },
];

export function analyzeScript(buffer, filename, identified) {
  const findings = [];
  const extension = (filename.split(".").pop() || "").toLowerCase();
  const isScript = SCRIPT_EXTENSIONS.has(extension) || identified.type === "script" || identified.type === "html" || identified.type === "text";
  if (!isScript && identified.type !== "unknown") {
    return { details: { scanned: false }, findings };
  }

  const text = buffer.toString("utf8");
  if (!text.trim()) return { details: { scanned: true }, findings };

  const details = { scanned: true, matches: [] };
  for (const pattern of PATTERNS) {
    if (pattern.regex.test(text)) {
      details.matches.push(pattern.id);
      findings.push({
        id: pattern.id,
        severity: pattern.severity,
        title: pattern.title,
        detail: pattern.detail,
      });
    }
  }

  const longBase64 = text.match(/[A-Za-z0-9+/]{120,}={0,2}/);
  if (longBase64) {
    findings.push({
      id: "script-long-base64",
      severity: "medium",
      title: "Long Base64-looking blob",
      detail: "A large encoded block can hide a second-stage script or binary.",
    });
  }

  if (identified.type === "html" && /<script[\s>]/i.test(text) && /(?:eval|atob|fromCharCode|document\.write)/i.test(text)) {
    findings.push({
      id: "html-obfuscated-script",
      severity: "medium",
      title: "HTML page contains obfuscated script",
      detail: "The page includes script code that decodes or evaluates content at runtime.",
    });
  }

  return { details, findings };
}

export { SCRIPT_EXTENSIONS };
