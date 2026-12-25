import { analyzeWithRules, getRiskLevel } from "../lib/rules.js";
import { getActiveProvider, runVisionAnalysis } from "../lib/aiProviders.js";
import { checkRateLimit, getClientIp } from "../lib/rateLimit.js";

const MAX_IMAGE_BYTES = 5 * 1024 * 1024; // 5 MB exact PRD cap
const ALLOWED_MIME = new Set(["image/jpeg", "image/png"]);

function readJsonBody(req) {
  if (req.body && typeof req.body === "object") {
    return Promise.resolve(req.body);
  }
  return new Promise((resolve, reject) => {
    let raw = "";
    let totalBytes = 0;
    const maxBodyBytes = 8 * 1024 * 1024; // base64 overhead (~33%) for 5 MB image
    req.on("data", (chunk) => {
      totalBytes += chunk.length;
      if (totalBytes > maxBodyBytes) {
        reject(new Error("PAYLOAD_TOO_LARGE"));
        req.destroy();
        return;
      }
      raw += chunk.toString("utf8");
    });
    req.on("end", () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("INVALID_JSON"));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  res.end(JSON.stringify(payload));
}

function verifyImageMagicBytes(buf, mimeType) {
  if (!buf || buf.length < 8) return false;
  if (mimeType === "image/jpeg") {
    return buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  }
  if (mimeType === "image/png") {
    return (
      buf[0] === 0x89 &&
      buf[1] === 0x50 &&
      buf[2] === 0x4e &&
      buf[3] === 0x47 &&
      buf[4] === 0x0d &&
      buf[5] === 0x0a &&
      buf[6] === 0x1a &&
      buf[7] === 0x0a
    );
  }
  return false;
}

function mergeStrings(primary = [], secondary = [], maxItems = 10) {
  const out = [];
  const seen = new Set();
  for (const item of [...primary, ...secondary]) {
    const clean = String(item || "").trim();
    if (!clean) continue;
    const key = clean.toLowerCase().slice(0, 60);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(clean);
    if (out.length >= maxItems) break;
  }
  return out;
}

const VALID_SCAM_TYPES = new Set([
  "urgency",
  "threat",
  "fake_kyc",
  "lottery",
  "job",
  "loan",
  "otp_theft",
  "digital_arrest",
  "phishing_link",
  "impersonation",
  "malware",
  "prompt_injection",
]);

function getFallbackNotice(lang, reason, needsManualText) {
  if (needsManualText) {
    if (lang === "hi") {
      return reason === "no_api_key"
        ? "एआई इमेज रीडिंग अभी कॉन्फ़िगर नहीं है। यह एक बेसिक जांच (Basic Check) है — कृपया संदेश का टेक्स्ट नीचे बॉक्स में टाइप या पेस्ट करें और 'टेक्स्ट दोबारा जांचें' दबाएं।"
        : "एआई सेवा अभी व्यस्त या उपलब्ध नहीं है। यह एक बेसिक जांच (Basic Check) है — कृपया संदेश का टेक्स्ट नीचे लिखें और नियम-आधारित जांच चलाएं।";
    }
    if (lang === "kn") {
      return reason === "no_api_key"
        ? "ಎಐ ಚಿತ್ರ ಓದುವ ಸೇವೆ ಪ್ರಸ್ತುತ ಕಾನ್ಫಿಗರ್ ಆಗಿಲ್ಲ. ಇದು ಬೇಸಿಕ್ ಚೆಕ್ (Basic Check) — ದಯವಿಟ್ಟು ಸಂದೇಶದ ಪಠ್ಯವನ್ನು ಕೆಳಗಿನ ಬಾಕ್ಸ್‌ನಲ್ಲಿ ಟೈಪ್ ಅಥವಾ ಪೇಸ್ಟ್ ಮಾಡಿ 'ಪಠ್ಯ ಮರು-ಪರಿಶೀಲಿಸಿ' ಒತ್ತಿ."
        : "ಎಐ ಸೇವೆ ಪ್ರಸ್ತುತ ಲಭ್ಯವಿಲ್ಲ. ಇದು ಬೇಸಿಕ್ ಚೆಕ್ (Basic Check) — ದಯವಿಟ್ಟು ಸಂದೇಶದ ಪಠ್ಯವನ್ನು ಕೆಳಗೆ ನಮೂದಿಸಿ ನಿಯಮ-ಆಧಾರಿತ ಪರೀಕ್ಷೆ ನಡೆಸಿ.";
    }
    return reason === "no_api_key"
      ? "AI image reading is not configured on this server yet. Showing Basic Check mode — paste or type the message text below and click Re-analyse Text for an instant rule-based check."
      : "The AI service is temporarily unavailable or timed out. Falling back to Basic Check mode — review or type the message text below to run the fixed-rules check.";
  }

  if (lang === "hi") {
    return "यह परिणाम केवल निश्चित नियम जांच (Basic Check) पर आधारित है क्योंकि एआई सेवा अभी उपलब्ध नहीं है। कोई भी संदेह होने पर आधिकारिक माध्यम से पुष्टि करें।";
  }
  if (lang === "kn") {
    return "ಎಐ ಸೇವೆ ಪ್ರಸ್ತುತ ಲಭ್ಯವಿಲ್ಲದ ಕಾರಣ ಈ ಫಲಿತಾಂಶವು ನಿಯಮ ಆಧಾರಿತ ಬೇಸಿಕ್ ಚೆಕ್ (Basic Check) ಮೇಲೆ ಆಧಾರಿತವಾಗಿದೆ. ಸಂದೇಹವಿದ್ದರೆ ಅಧಿಕೃತ ಮೂಲದಿಂದ ಪರಿಶೀಲಿಸಿ.";
  }
  return "This result is from Basic Check (fixed-rules engine only) because AI analysis is currently unavailable. Always verify independently if unsure.";
}

export default async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    return res.end();
  }
  if (req.method !== "POST") {
    return sendJson(res, 405, { error: "Method not allowed. Use POST." });
  }

  const maxReq = Number(process.env.RATE_LIMIT_ANALYZE_MAX || 20);
  const windowMs = Number(process.env.RATE_LIMIT_WINDOW_MS || 10 * 60 * 1000);
  const ip = getClientIp(req);
  const rl = checkRateLimit(`analyze:${ip}`, maxReq, windowMs);
  if (!rl.allowed) {
    res.setHeader("Retry-After", String(rl.retryAfterSec));
    return sendJson(res, 429, {
      error: "Too many analysis requests. Please wait a few minutes or use Basic Check offline.",
      retryAfterSec: rl.retryAfterSec,
    });
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch (err) {
    if (err.message === "PAYLOAD_TOO_LARGE") {
      return sendJson(res, 413, { error: "Image payload is too large (max 5 MB)." });
    }
    return sendJson(res, 400, { error: "Invalid JSON request body." });
  }

  const lang = ["en", "hi", "kn"].includes(body.lang) ? body.lang : "en";
  const userText = typeof body.userText === "string" ? body.userText.trim().slice(0, 6000) : "";
  const consent = Boolean(body.consent);
  const hasImage = typeof body.imageBase64 === "string" && body.imageBase64.length > 0;
  let mimeType = typeof body.mimeType === "string" ? body.mimeType.toLowerCase().trim() : "";

  if (!consent) {
    return sendJson(res, 400, {
      error: "User consent is required before analyzing a screenshot or message.",
    });
  }

  if (!hasImage && !userText) {
    return sendJson(res, 400, {
      error: "Please upload a JPG/PNG screenshot or enter message text to analyze.",
    });
  }

  let cleanBase64 = "";
  if (hasImage) {
    if (!ALLOWED_MIME.has(mimeType)) {
      return sendJson(res, 400, {
        error: "Unsupported file type. Only JPG and PNG screenshots are allowed.",
      });
    }
    cleanBase64 = body.imageBase64.replace(/^data:image\/(?:jpeg|jpg|png);base64,/i, "").trim();
    const imgBuf = Buffer.from(cleanBase64, "base64");
    if (imgBuf.length === 0 || imgBuf.length > MAX_IMAGE_BYTES) {
      return sendJson(res, 413, {
        error: "Image must be a valid JPG or PNG file under 5 MB.",
      });
    }
    if (!verifyImageMagicBytes(imgBuf, mimeType)) {
      return sendJson(res, 400, {
        error: "File content does not match a valid JPG or PNG image.",
      });
    }
  }

  const startMs = Date.now();
  const provider = getActiveProvider();
  const textOnlyFallback = !provider || Boolean(body.forceBasicCheck);

  if (!textOnlyFallback) {
    try {
      const aiRaw = await runVisionAnalysis({
        provider,
        imageBase64: hasImage ? cleanBase64 : "",
        mimeType: hasImage ? mimeType : "",
        userText,
        lang,
      });

      const extractedText = userText || String(aiRaw.extractedText || "").trim();
      const sender = String(aiRaw.sender || "").trim();
      const aiLinks = Array.isArray(aiRaw.links) ? aiRaw.links.map(String) : [];

      const ruleResult = analyzeWithRules({
        text: extractedText,
        sender,
        links: aiLinks,
        lang,
      });

      const aiScore = Math.max(0, Math.min(100, Math.round(Number(aiRaw.score) || 0)));
      // Fixed rules run alongside the AI and raise the score whenever matched.
      let finalScore = aiScore;
      if (ruleResult.ruleFlags.length > 0) {
        const boost = Math.min(25, Math.round(ruleResult.score * 0.22));
        finalScore = Math.max(aiScore, ruleResult.score, Math.min(100, aiScore + (aiScore < 70 ? boost : 0)));
      }
      finalScore = Math.max(0, Math.min(100, finalScore));

      const riskLevel = getRiskLevel(finalScore);
      const aiScamTypes = (Array.isArray(aiRaw.scamTypes) ? aiRaw.scamTypes : [])
        .map((t) => String(t).toLowerCase().trim())
        .filter((t) => VALID_SCAM_TYPES.has(t));
      const scamTypes = [...new Set([...aiScamTypes, ...ruleResult.scamTypes])];

      const aiReasons = Array.isArray(aiRaw.reasons) ? aiRaw.reasons : [];
      const aiConsequences = Array.isArray(aiRaw.consequences) ? aiRaw.consequences : [];
      const aiAdvice = Array.isArray(aiRaw.advice) ? aiRaw.advice : [];

      return sendJson(res, 200, {
        mode: "ai",
        provider: provider.name,
        needsManualText: false,
        durationMs: Date.now() - startMs,
        extractedText,
        extractedSender: sender || ruleResult.extractedSender,
        extractedLinks: ruleResult.extractedLinks,
        score: finalScore,
        aiScore,
        ruleScore: ruleResult.score,
        riskLevel,
        scamTypes,
        ruleFlags: ruleResult.ruleFlags.map((f) => ({
          id: f.id,
          category: f.category,
          severity: f.severity,
          title: f.title[lang] || f.title.en,
          detail: f.detail[lang] || f.detail.en,
          evidence: f.evidence,
        })),
        reasons: mergeStrings(aiReasons, ruleResult.reasons, 8),
        consequences: mergeStrings(aiConsequences, ruleResult.consequenceText, 6),
        advice: mergeStrings(aiAdvice, ruleResult.advice, 6),
        notice: "",
      });
    } catch (err) {
      // Log only error class/message without user data or secrets
      console.warn("AI analysis failed, falling back to basic rules:", err?.message || "unknown error");
      const fallbackReason = "ai_unavailable";
      const ruleResult = analyzeWithRules({ text: userText, lang });
      const needsManualText = hasImage && !userText;
      return sendJson(res, 200, {
        mode: "basic_check",
        fallbackReason,
        needsManualText,
        durationMs: Date.now() - startMs,
        extractedText: userText,
        extractedSender: ruleResult.extractedSender,
        extractedLinks: ruleResult.extractedLinks,
        score: needsManualText ? 0 : ruleResult.score,
        aiScore: null,
        ruleScore: needsManualText ? 0 : ruleResult.score,
        riskLevel: needsManualText ? "low" : ruleResult.riskLevel,
        scamTypes: needsManualText ? [] : ruleResult.scamTypes,
        ruleFlags: needsManualText
          ? []
          : ruleResult.ruleFlags.map((f) => ({
              id: f.id,
              category: f.category,
              severity: f.severity,
              title: f.title[lang] || f.title.en,
              detail: f.detail[lang] || f.detail.en,
              evidence: f.evidence,
            })),
        reasons: needsManualText ? [] : ruleResult.reasons,
        consequences: needsManualText ? [] : ruleResult.consequenceText,
        advice: ruleResult.advice,
        notice: getFallbackNotice(lang, fallbackReason, needsManualText),
      });
    }
  }

  // No AI key configured or forced basic check -> honest, instant fixed-rules fallback
  const fallbackReason = provider ? "basic_requested" : "no_api_key";
  const needsManualText = hasImage && !userText;
  const ruleResult = analyzeWithRules({ text: userText, lang });

  return sendJson(res, 200, {
    mode: "basic_check",
    fallbackReason,
    needsManualText,
    durationMs: Date.now() - startMs,
    extractedText: userText,
    extractedSender: ruleResult.extractedSender,
    extractedLinks: ruleResult.extractedLinks,
    score: needsManualText ? 0 : ruleResult.score,
    aiScore: null,
    ruleScore: needsManualText ? 0 : ruleResult.score,
    riskLevel: needsManualText ? "low" : ruleResult.riskLevel,
    scamTypes: needsManualText ? [] : ruleResult.scamTypes,
    ruleFlags: needsManualText
      ? []
      : ruleResult.ruleFlags.map((f) => ({
          id: f.id,
          category: f.category,
          severity: f.severity,
          title: f.title[lang] || f.title.en,
          detail: f.detail[lang] || f.detail.en,
          evidence: f.evidence,
        })),
    reasons: needsManualText ? [] : ruleResult.reasons,
    consequences: needsManualText ? [] : ruleResult.consequenceText,
    advice: ruleResult.advice,
    notice: getFallbackNotice(lang, fallbackReason, needsManualText),
  });
}
