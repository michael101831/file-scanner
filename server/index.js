import cors from "cors";
import express from "express";
import { onRequest } from "firebase-functions/v2/https";
import multer from "multer";
import { scanBuffer } from "./src/scanner/index.js";
import { scanGithubRepo } from "./src/github.js";

const PORT = Number(process.env.PORT) || 8787;
const MAX_BYTES = 32 * 1024 * 1024;
const runningOnFirebase = Boolean(process.env.FUNCTION_TARGET || process.env.K_SERVICE || process.env.FIREBASE_CONFIG);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_BYTES, files: 1 },
  streamHandler(req, busboy) {
    if (req.rawBody) {
      busboy.end(req.rawBody);
      return;
    }
    req.pipe(busboy);
  },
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
  if (res.headersSent) {
    next(error);
    return;
  }
  if (error instanceof multer.MulterError && error.code === "LIMIT_FILE_SIZE") {
    res.status(413).json({ error: "File is larger than the 32 MB scan limit." });
    return;
  }
  console.error(error);
  res.status(error.status || 500).json({ error: "The file could not be scanned." });
});

if (!runningOnFirebase) {
  app.listen(PORT, () => {
    console.log(`DropCheck API listening on http://localhost:${PORT}`);
  });
}

export const api = onRequest(
  {
    region: "us-central1",
    invoker: "public",
    cors: true,
    timeoutSeconds: 60,
    memory: "1GiB",
    maxInstances: 5,
  },
  app,
);
