import { hashBuffer } from "./scanner/hashes.js";
import { scanBuffer } from "./scanner/index.js";
import { scoreFindings } from "./scanner/score.js";
import { extractZipEntry, listZipEntries } from "./scanner/archive.js";

const ALLOWED_HOSTS = new Set([
  "api.github.com",
  "github.com",
  "www.github.com",
  "codeload.github.com",
  "objects.githubusercontent.com",
]);

const SKIP_PATH = /(^|\/)(node_modules|\.git|dist|build|coverage|\.next|vendor|__pycache__|\.venv|venv|\.turbo)(\/|$)/i;
const MAX_DOWNLOAD_BYTES = 40 * 1024 * 1024;
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_FILES = 250;

export function parseGithubRepoUrl(input) {
  const raw = String(input || "").trim();
  if (!raw) return null;

  let url;
  try {
    url = new URL(raw.includes("://") ? raw : `https://${raw}`);
  } catch {
    return null;
  }

  if (!["github.com", "www.github.com"].includes(url.hostname.toLowerCase())) {
    return null;
  }

  const parts = url.pathname.split("/").filter(Boolean);
  if (parts.length < 2) return null;

  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, "");
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) return null;

  let ref = null;
  if ((parts[2] === "tree" || parts[2] === "blob") && parts[3]) {
    ref = decodeURIComponent(parts.slice(3).join("/"));
  }

  return {
    owner,
    repo,
    ref,
    url: `https://github.com/${owner}/${repo}`,
  };
}

export async function scanGithubRepo(input) {
  const started = Date.now();
  const parsed = parseGithubRepoUrl(input);
  if (!parsed) {
    const error = new Error("Enter a GitHub repository link such as https://github.com/owner/repo.");
    error.status = 400;
    throw error;
  }

  const repoInfo = await githubJson(`https://api.github.com/repos/${parsed.owner}/${parsed.repo}`);
  const ref = parsed.ref || repoInfo.default_branch || "main";
  const zipBuffer = await githubBuffer(
    `https://api.github.com/repos/${parsed.owner}/${parsed.repo}/zipball/${encodeURIComponent(ref)}`,
  );

  const entries = listZipEntries(zipBuffer).filter((entry) => !entry.name.endsWith("/"));
  const files = [];
  const skipped = [];
  const repoFindings = [];

  for (const entry of entries) {
    const relativePath = stripRootFolder(entry.name);
    if (!relativePath || SKIP_PATH.test(relativePath)) {
      skipped.push({ path: relativePath || entry.name, reason: "skipped folder" });
      continue;
    }
    if (files.length >= MAX_FILES) {
      skipped.push({ path: relativePath, reason: "file limit reached" });
      continue;
    }
    if (entry.uncompressedSize > MAX_FILE_BYTES) {
      skipped.push({ path: relativePath, reason: "file larger than 8 MB" });
      continue;
    }

    const content = extractZipEntry(zipBuffer, entry, MAX_FILE_BYTES);
    if (!content) {
      skipped.push({ path: relativePath, reason: "could not extract" });
      continue;
    }

    const result = scanBuffer(content, relativePath);
    files.push({
      path: relativePath,
      size: result.size,
      score: result.score,
      verdict: result.verdict,
      identified: result.identified,
      findings: result.findings,
      hashes: result.hashes,
    });
  }

  files.sort((a, b) => b.score - a.score || a.path.localeCompare(b.path));

  const flagged = files.filter((file) => file.findings.length);
  for (const file of flagged.slice(0, 25)) {
    for (const finding of file.findings) {
      repoFindings.push({
        ...finding,
        id: `${finding.id}:${file.path}`,
        title: `${finding.title} in ${file.path}`,
      });
    }
  }

  if (!files.length) {
    repoFindings.push({
      id: "repo-empty",
      severity: "info",
      title: "No files were scanned",
      detail: "The repository download did not contain readable files within the scan limits.",
    });
  }

  if (skipped.length) {
    repoFindings.push({
      id: "repo-skipped",
      severity: "info",
      title: "Some repository files were skipped",
      detail: `${skipped.length} paths were skipped because of folder rules, size limits, or the ${MAX_FILES}-file cap.`,
    });
  }

  const scored = scoreFindings(repoFindings);
  const worstFileScore = files.reduce((max, file) => Math.max(max, file.score), 0);
  const score = Math.max(scored.score, worstFileScore);
  const verdict = score >= 80 || files.some((file) => file.verdict.id === "malicious")
    ? { id: "malicious", label: "Likely harmful", tone: "critical" }
    : score >= 45 || files.some((file) => file.verdict.id === "suspicious")
      ? { id: "suspicious", label: "Suspicious", tone: "high" }
      : scored.verdict;

  return {
    kind: "repo",
    filename: `${parsed.owner}/${parsed.repo}`,
    size: zipBuffer.length,
    hashes: hashBuffer(zipBuffer),
    entropy: null,
    identified: { type: "repo", label: "GitHub repository", mime: "application/zip", source: "github" },
    extension: "",
    repo: {
      owner: parsed.owner,
      name: parsed.repo,
      url: parsed.url,
      ref,
      defaultBranch: repoInfo.default_branch,
      private: Boolean(repoInfo.private),
      scannedFiles: files.length,
      skippedFiles: skipped.length,
      flaggedFiles: flagged.length,
    },
    files,
    skipped: skipped.slice(0, 40),
    findings: scored.findings,
    score,
    verdict,
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    disclaimer: "Heuristic scan only. This is not a substitute for antivirus software.",
  };
}

function stripRootFolder(name) {
  const parts = name.split("/").filter(Boolean);
  return parts.length > 1 ? parts.slice(1).join("/") : name;
}

async function githubJson(url) {
  const response = await githubFetch(url, "application/vnd.github+json");
  if (response.status === 404) {
    const error = new Error("That repository was not found. Private repos need a GITHUB_TOKEN on the server.");
    error.status = 404;
    throw error;
  }
  if (response.status === 403) {
    const error = new Error("GitHub refused the request. The API rate limit may have been reached.");
    error.status = 403;
    throw error;
  }
  if (!response.ok) {
    const error = new Error("GitHub could not return that repository.");
    error.status = 502;
    throw error;
  }
  return response.json();
}

async function githubBuffer(url) {
  const response = await githubFetch(url, "application/vnd.github+json");
  if (!response.ok) {
    const error = new Error("The repository archive could not be downloaded.");
    error.status = 502;
    throw error;
  }

  const length = Number(response.headers.get("content-length") || 0);
  if (length > MAX_DOWNLOAD_BYTES) {
    const error = new Error("That repository archive is larger than the 40 MB download limit.");
    error.status = 413;
    throw error;
  }

  const buffer = Buffer.from(await response.arrayBuffer());
  if (buffer.length > MAX_DOWNLOAD_BYTES) {
    const error = new Error("That repository archive is larger than the 40 MB download limit.");
    error.status = 413;
    throw error;
  }
  return buffer;
}

async function githubFetch(url, accept) {
  let current = url;
  for (let hop = 0; hop < 5; hop += 1) {
    const parsed = new URL(current);
    if (!ALLOWED_HOSTS.has(parsed.hostname.toLowerCase())) {
      const error = new Error("Refusing to download from a non-GitHub host.");
      error.status = 400;
      throw error;
    }

    const headers = {
      "User-Agent": "DropCheck-file-scanner",
      Accept: accept,
    };
    if (process.env.GITHUB_TOKEN) {
      headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
    }

    const response = await fetch(current, { headers, redirect: "manual" });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");
      if (!location) break;
      current = new URL(location, current).toString();
      continue;
    }
    return response;
  }

  const error = new Error("GitHub redirected too many times.");
  error.status = 502;
  throw error;
}
