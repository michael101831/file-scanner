import cors from "cors";
import express from "express";
import multer from "multer";
import { scanBuffer } from "./src/scanner/index.js";
import { scanGithubRepo } from "./src/github.js";

const PORT = Number(process.env.PORT) || 8787;
const MAX_BYTES = 32 * 1024 * 1024;

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BYTES, files: 1 },
});

const app = express();
app.use(cors());
app.use(express.json({ limit: "1mb" }));

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "dropcheck", maxBytes: MAX_BYTES });
});

app.post("/api/scan-repo", async (req, res) => {
  try {
    const result = await scanGithubRepo(req.body?.url);
    res.json(result);
  } catch (error) {
    const status = error.status || 500;
    if (status >= 500) console.error(error);
    res.status(status).json({ error: error.message || "The repository could not be scanned." });
  }
});

app.post("/api/scan", upload.single("file"), (req, res) => {
  if (!req.file) {
    res.status(400).json({ error: "Choose a file to scan." });
    return;
  }

  try {
    const result = scanBuffer(req.file.buffer, req.file.originalname || "upload.bin");
    res.json(result);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "The file could not be scanned." });
  }
});

app.use((error, _req, res, next) => {
  if (error instanceof multer.MulterError && error.code === "LIMIT_FILE_SIZE") {
    res.status(413).json({ error: "File is larger than the 32 MB scan limit." });
    return;
  }
  next(error);
});

app.listen(PORT, () => {
  console.log(`DropCheck API listening on http://localhost:${PORT}`);
});
