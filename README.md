# DropCheck

A local website that scans downloaded files and public GitHub repositories for suspicious traits before you open them or give them to an AI.

DropCheck runs heuristic checks on this machine: file hashes, type/header inspection, entropy, executable structure, document macros, script obfuscation, archive contents, and hidden AI-directed instructions. Uploaded files are held in memory for the scan and then discarded. Repository scans download a GitHub ZIP archive, inspect the files, and discard the archive afterward.

This is a first-pass inspector, not a replacement for antivirus software.

## Run locally

```bash
npm run install:all
npm run dev
```

- App: http://localhost:5173
- API: http://localhost:8787

Optional: set `GITHUB_TOKEN` if you need a higher GitHub API rate limit or access to a private repository.

## Live site

- App: https://file-scanner-fb.web.app
- GitHub: https://github.com/michael101831/file-scanner

The live site hosts the React app on Firebase Hosting and runs the scan API as a Cloud Function.

## What it checks

- SHA-256 / SHA-1 / MD5 hashes
- Magic-byte file type vs. the filename extension
- Double extensions, hidden executable suffixes, and right-to-left override characters
- Shannon entropy (packed or encrypted payloads tend to score high)
- Windows PE structure, section names, and imported APIs
- PDF JavaScript, launch actions, and embedded files
- Office macros and OLE/OOXML containers
- Script obfuscation patterns
- Archive contents, nested executables, and path traversal names
- Hidden or instruction-like text aimed at an AI, including comments, metadata, and zero-width characters
- The EICAR antivirus test string

## GitHub repositories

Paste a link such as `https://github.com/owner/repo`. DropCheck only downloads from GitHub hosts, skips folders like `node_modules`, and scans up to 250 files.

## Test files

Use **Try a clean sample**, **Try the EICAR test file**, or **Try an AI-instruction sample** in the UI. EICAR is the industry-standard harmless string used to confirm that a scanner is working.
