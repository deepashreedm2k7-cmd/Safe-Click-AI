// Lightweight local development server (zero extra packages).
// Serves static files from public/ and mounts the exact same Vercel handlers at /api/*.
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, "public");

// Load .env manually if present (never prints values)
const envPath = path.join(__dirname, ".env");
if (fs.existsSync(envPath)) {
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
    if (key && !(key in process.env)) {
      process.env[key] = val;
    }
  }
}

import analyzeHandler from "./api/analyze.js";
import chatHandler from "./api/chat.js";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
  ".ttf": "font/ttf",
  ".ico": "image/x-icon",
};

const PORT = Number(process.env.PORT || 3000);

const server = http.createServer(async (req, res) => {
  try {
    const urlObj = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    const pathname = decodeURIComponent(urlObj.pathname);

    // Security headers matching vercel.json
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    );

    if (pathname === "/api/analyze") {
      return await analyzeHandler(req, res);
    }
    if (pathname === "/api/chat") {
      return await chatHandler(req, res);
    }
    if (pathname === "/api/health") {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      return res.end(
        JSON.stringify({
          ok: true,
          aiConfigured: Boolean(process.env.GEMINI_API_KEY || process.env.ANTHROPIC_API_KEY),
          provider: process.env.GEMINI_API_KEY
            ? "gemini"
            : process.env.ANTHROPIC_API_KEY
            ? "anthropic"
            : "basic_check",
        })
      );
    }

    // Serve static files from public/ safely (prevent path traversal)
    let filePath = path.join(PUBLIC_DIR, pathname === "/" ? "index.html" : pathname);
    const resolved = path.resolve(filePath);
    if (!resolved.startsWith(path.resolve(PUBLIC_DIR))) {
      res.statusCode = 403;
      return res.end("Forbidden");
    }

    if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
      const indexFile = path.join(PUBLIC_DIR, "index.html");
      if (pathname !== "/" && !path.extname(pathname) && fs.existsSync(indexFile)) {
        res.statusCode = 200;
        res.setHeader("Content-Type", MIME[".html"]);
        return fs.createReadStream(indexFile).pipe(res);
      }
      res.statusCode = 404;
      return res.end("Not found");
    }

    const ext = path.extname(resolved).toLowerCase();
    res.statusCode = 200;
    res.setHeader("Content-Type", MIME[ext] || "application/octet-stream");
    fs.createReadStream(resolved).pipe(res);
  } catch (err) {
    console.error("Server error:", err?.message || err);
    if (!res.headersSent) {
      res.statusCode = 500;
      res.end("Internal server error");
    }
  }
});

server.listen(PORT, "127.0.0.1", () => {
  const mode = process.env.GEMINI_API_KEY
    ? "Gemini AI"
    : process.env.ANTHROPIC_API_KEY
    ? "Anthropic Claude AI"
    : "Basic Check (no AI key set — add GEMINI_API_KEY or ANTHROPIC_API_KEY in .env for vision/AI chat)";
  console.log(`SAFE CLICK-AI running at http://localhost:${PORT} [${mode}]`);
});
