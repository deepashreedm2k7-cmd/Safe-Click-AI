import { containsSensitiveData } from "../lib/rules.js";
import { getActiveProvider, runChatReply } from "../lib/aiProviders.js";
import { checkRateLimit, getClientIp } from "../lib/rateLimit.js";

function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return Promise.resolve(req.body);
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk.toString("utf8");
      if (raw.length > 100 * 1024) {
        reject(new Error("PAYLOAD_TOO_LARGE"));
        req.destroy();
      }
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

function buildFallbackReply(userMessage, lang, context) {
  const q = String(userMessage || "").toLowerCase();

  const replies = {
    en: {
      secretWarn:
        "Please DO NOT share OTPs, PINs, CVV, passwords, or card numbers here or with anyone else. Even banks and police never ask for them. If you already shared one, call your bank immediately and dial 1930.",
      lostMoney:
        "Act right now — do NOT wait for a letter:\n1. Call the National Cyber Crime Helpline 1930 immediately.\n2. Inform your bank to block your card/UPI/account and note the complaint number.\n3. File at cybercrime.gov.in with screenshots and transaction IDs.\nYou can then use 'File a report' here to prepare a formal letter for your local cyber crime police station.",
      reportNoLoss:
        "If no money was lost, report the suspicious SMS, call, or WhatsApp message through Chakshu on Sanchar Saathi (sancharsaathi.gov.in). Block the sender and do not click any links or call numbers from the message.",
      whyFlagged: context
        ? `This message scored ${context.score}/100 (${context.riskLevel === "high" ? "High risk" : context.riskLevel === "suspicious" ? "Suspicious" : "No clear warning signs found"}). ${
            (context.reasons || []).slice(0, 2).join(" ") || ""
          } Remember: even a low score cannot guarantee safety — verify directly through official contacts.`
        : "Please upload a screenshot or enter message text first so I can explain the specific warning signs found.",
      digitalArrest:
        "There is NO such thing as a 'digital arrest'. CBI, police, customs, and courts never interrogate people over Skype/WhatsApp video calls or ask for money to 'clear your name'. Hang up immediately, tell a family member, and call 1930 if threatened.",
      otpHelp:
        "Never share an OTP, UPI PIN, or scan a QR code to 'receive' money or a refund — PINs and QR codes are only for paying out. Official banks never call asking you to read out an OTP.",
      linkHelp:
        "Do not tap shortened links (like bit.ly), misspelled bank links, or .apk downloads from SMS or WhatsApp. Open the official bank app or type the official website address directly in your browser.",
      general:
        "I am in Basic Assistant mode (AI chat key not set). Key safety tips:\n• Money lost? Call 1930 immediately, inform your bank, and file at cybercrime.gov.in.\n• Suspicious message, no loss? Report via Chakshu on sancharsaathi.gov.in.\n• Never share OTPs, PINs, or passwords, and never install unknown APK apps.",
    },
    hi: {
      secretWarn:
        "कृपया ओटीपी, पिन, सीवीवी, पासवर्ड या कार्ड नंबर यहां या किसी और के साथ साझा न करें। असली बैंक या पुलिस इन्हें कभी नहीं मांगते। यदि साझा कर दिया है तो तुरंत अपने बैंक को बताएं और 1930 पर कॉल करें।",
      lostMoney:
        "तुरंत कार्रवाई करें — पत्र का इंतजार न करें:\n1. अभी 1930 (राष्ट्रीय साइबर अपराध हेल्पलाइन) पर कॉल करें।\n2. अपने बैंक को कॉल करके कार्ड/यूपीआई/खाता फ्रीज कराएं।\n3. स्क्रीनशॉट और ट्रांजैक्शन आईडी के साथ cybercrime.gov.in पर शिकायत दर्ज करें।\nइसके बाद यहां 'शिकायत दर्ज करें' से पुलिस स्टेशन के लिए औपचारिक पत्र बना सकते हैं।",
      reportNoLoss:
        "यदि पैसे का नुकसान नहीं हुआ है, तो संदिग्ध SMS, कॉल या व्हाट्सएप संदेश की रिपोर्ट संचार साथी (sancharsaathi.gov.in) पर 'चक्षु' (Chakshu) के जरिए करें और भेजने वाले को ब्लॉक कर दें।",
      whyFlagged: context
        ? `इस संदेश का स्कोर ${context.score}/100 है (${context.riskLevel === "high" ? "उच्च जोखिम" : context.riskLevel === "suspicious" ? "संदिग्ध" : "कोई स्पष्ट चेतावनी संकेत नहीं मिला"})। ${
            (context.reasons || []).slice(0, 2).join(" ") || ""
          } कम स्कोर भी पूरी तरह सुरक्षित होने की गारंटी नहीं है — हमेशा आधिकारिक नंबर से जांचें।`
        : "कृपया पहले स्क्रीनशॉट अपलोड करें या संदेश का टेक्स्ट दर्ज करें ताकि मैं इसके चेतावनी संकेत समझा सकूं।",
      digitalArrest:
        "'डिजिटल अरेस्ट' नाम की कोई कानूनी प्रक्रिया नहीं होती। पुलिस, सीबीआई या अदालत कभी वीडियो कॉल पर पूछताछ या पैसे नहीं मांगती। तुरंत कॉल काटें, परिवार को बताएं और 1930 पर संपर्क करें।",
      otpHelp:
        "पैसे पाने या रिफंड के लिए कभी ओटीपी, यूपीआई पिन न बताएं और न ही क्यूआर कोड स्कैन करें। कोई भी असली बैंक फोन पर ओटीपी नहीं मांगता।",
      linkHelp:
        "SMS या व्हाट्सएप में आए छोटे लिंक (bit.ly), नकली बैंक लिंक या .apk फाइल पर कभी क्लिक न करें। हमेशा आधिकारिक ऐप या वेबसाइट खुद खोलें।",
      general:
        "मैं अभी बेसिक सहायक मोड में हूं। मुख्य सुरक्षा सलाह:\n• पैसे गए? तुरंत 1930 पर कॉल करें, बैंक को बताएं और cybercrime.gov.in पर शिकायत करें।\n• केवल संदिग्ध संदेश? संचार साथी (sancharsaathi.gov.in) पर 'चक्षु' में रिपोर्ट करें।\n• ओटीपी, पिन या पासवर्ड कभी किसी को न बताएं।",
    },
    kn: {
      secretWarn:
        "ದಯವಿಟ್ಟು ಒಟಿಪಿ, ಪಿನ್, ಸಿವಿವಿ, ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಕಾರ್ಡ್ ಸಂಖ್ಯೆಯನ್ನು ಇಲ್ಲಿ ಅಥವಾ ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. ನಿಜವಾದ ಬ್ಯಾಂಕ್ ಅಥವಾ ಪೊಲೀಸರು ಇವುಗಳನ್ನು ಎಂದಿಗೂ ಕೇಳುವುದಿಲ್ಲ. ಈಗಾಗಲೇ ಹಂಚಿಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ ಬ್ಯಾಂಕ್‌ಗೆ ತಿಳಿಸಿ ಮತ್ತು 1930 ಗೆ ಕರೆ ಮಾಡಿ.",
      lostMoney:
        "ತಕ್ಷಣ ಕ್ರಮ ಕೈಗೊಳ್ಳಿ — ಪತ್ರಕ್ಕಾಗಿ ಕಾಯಬೇಡಿ:\n1. ತಕ್ಷಣ ರಾಷ್ಟ್ರೀಯ ಸೈಬರ್ ಅಪರಾಧ ಸಹಾಯವಾಣಿ 1930 ಗೆ ಕರೆ ಮಾಡಿ.\n2. ನಿಮ್ಮ ಕಾರ್ಡ್/ಯುಪಿಐ/ಖಾತೆ ಬ್ಲಾಕ್ ಮಾಡಲು ಬ್ಯಾಂಕ್‌ಗೆ ತಿಳಿಸಿ.\n3. ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಮತ್ತು ಟ್ರಾನ್ಸಾಕ್ಷನ್ ಐಡಿಯೊಂದಿಗೆ cybercrime.gov.in ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ.\nನಂತರ 'ದೂರು ಸಲ್ಲಿಸಿ' ಬಟನ್ ಬಳಸಿ ಪೊಲೀಸ್ ಠಾಣೆಗೆ ಪತ್ರ ಸಿದ್ಧಪಡಿಸಿ.",
      reportNoLoss:
        "ಹಣ ಕಳೆದುಕೊಳ್ಳದಿದ್ದರೆ, ಈ ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶವನ್ನು ಸಂಚಾರ್ ಸಾಥಿ (sancharsaathi.gov.in) ನ 'ಚಕ್ಷು' (Chakshu) ಮೂಲಕ ವರದಿ ಮಾಡಿ ಮತ್ತು ಕಳುಹಿಸಿದವರನ್ನು ಬ್ಲಾಕ್ ಮಾಡಿ.",
      whyFlagged: context
        ? `ಈ ಸಂದೇಶದ ಸ್ಕೋರ್ ${context.score}/100 (${context.riskLevel === "high" ? "ಹೆಚ್ಚಿನ ಅಪಾಯ" : context.riskLevel === "suspicious" ? "ಅನುಮಾನಾಸ್ಪದ" : "ಸ್ಪಷ್ಟ ಎಚ್ಚರಿಕೆ ಚಿಹ್ನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ"}). ${
            (context.reasons || []).slice(0, 2).join(" ") || ""
          } ಕಡಿಮೆ ಸ್ಕೋರ್ ಕೂಡ ಸಂಪೂರ್ಣ ಸುರಕ್ಷಿತವೆಂಬ ಖಾತರಿ ಅಲ್ಲ.`
        : "ಮೊದಲು ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅಪ್‌ಲೋಡ್ ಮಾಡಿ ಅಥವಾ ಸಂದೇಶದ ಪಠ್ಯ ನಮೂದಿಸಿ, ಆಗ ನಾನು ಕಂಡುಬಂದ ಎಚ್ಚರಿಕೆಗಳನ್ನು ವಿವರಿಸಬಲ್ಲೆ.",
      digitalArrest:
        "'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಎಂಬ ಕಾನೂನು ಕ್ರಮವೇ ಇಲ್ಲ. ಸಿಬಿಐ, ಪೊಲೀಸ್ ಅಥವಾ ನ್ಯಾಯಾಲಯ ಎಂದಿಗೂ ವಿಡಿಯೋ ಕರೆಯಲ್ಲಿ ವಿಚಾರಣೆ ನಡೆಸುವುದಿಲ್ಲ ಅಥವಾ ಹಣ ಕೇಳುವುದಿಲ್ಲ. ತಕ್ಷಣ ಕರೆ ಕಟ್ ಮಾಡಿ ಮತ್ತು 1930 ಗೆ ಕರೆ ಮಾಡಿ.",
      otpHelp:
        "ಹಣ ಪಡೆಯಲು ಅಥವಾ ರಿಫಂಡ್‌ಗಾಗಿ ಎಂದಿಗೂ ಒಟಿಪಿ, ಯುಪಿಐ ಪಿನ್ ಹೇಳಬೇಡಿ ಅಥವಾ ಕ್ಯೂಆರ್ ಕೋಡ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಬೇಡಿ. ನಿಜವಾದ ಬ್ಯಾಂಕ್ ಎಂದಿಗೂ ಒಟಿಪಿ ಕೇಳುವುದಿಲ್ಲ.",
      linkHelp:
        "SMS ಅಥವಾ ವಾಟ್ಸಾಪ್‌ನಲ್ಲಿ ಬರುವ ಚಿಕ್ಕ ಲಿಂಕ್‌ಗಳು (bit.ly), ನಕಲಿ ಬ್ಯಾಂಕ್ ಲಿಂಕ್ ಅಥವಾ .apk ಫೈಲ್‌ಗಳನ್ನು ಎಂದಿಗೂ ತೆರೆಯಬೇಡಿ. ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ವೆಬ್‌ಸೈಟ್ ಮಾತ್ರ ಬಳಸಿ.",
      general:
        "ನಾನು ಪ್ರಸ್ತುತ ಬೇಸಿಕ್ ಸಹಾಯಕ ಮೋಡ್‌ನಲ್ಲಿದ್ದೇನೆ. ಮುಖ್ಯ ಸುರಕ್ಷತಾ ಸಲಹೆಗಳು:\n• ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದೀರಾ? ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ, ಬ್ಯಾಂಕ್‌ಗೆ ತಿಳಿಸಿ ಮತ್ತು cybercrime.gov.in ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ.\n• ಕೇವಲ ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶವೇ? sancharsaathi.gov.in ನ ಚಕ್ಷು ಮೂಲಕ ವರದಿ ಮಾಡಿ.\n• ಒಟಿಪಿ, ಪಿನ್ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಯಾರಿಗೂ ನೀಡಬೇಡಿ.",
    },
  };

  const t = replies[lang] || replies.en;

  if (/(otp|pin|cvv|password|card number|ओटीपी|पिन|पासवर्ड|ಒಟಿಪಿ|ಪಿನ್)/i.test(q) && containsSensitiveData(userMessage).length > 0) {
    return t.secretWarn;
  }
  if (/(lost money|money gone|debited|cheated|scammed|transferred|paid|1930|पैसे कट|पैसे गए|ठग लिया|धोखा|ಹಣ ಹೋಯಿತು|ಹಣ ಕಳೆದು|ಮೋಸ)/i.test(q)) {
    return t.lostMoney;
  }
  if (/(chakshu|no loss|without loss|did not lose|report sms|sanchar|चक्षु|नुकसान नहीं|ಚಕ್ಷು|ನಷ್ಟ ಇಲ್ಲ)/i.test(q)) {
    return t.reportNoLoss;
  }
  if (/(digital arrest|police|cbi|customs|arrest|डिजिटल अरेस्ट|पुलिस|सीबीआई|ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್|ಪೊಲೀಸ್|ಸಿಬಿಐ)/i.test(q)) {
    return t.digitalArrest;
  }
  if (/(why|score|risk|reason|safe|genuine|क्यों|स्कोर|सुरक्षित|असली|ಏಕೆ|ಸ್ಕೋರ್|ಸುರಕ್ಷಿತ|ನಿಜ)/i.test(q)) {
    return t.whyFlagged;
  }
  if (/(otp|pin|qr|refund|ओटीपी|पिन|क्यूआर|ಒಟಿಪಿ|ಪಿನ್|ಕ್ಯೂಆರ್)/i.test(q)) {
    return t.otpHelp;
  }
  if (/(link|url|apk|click|bit\.ly|लिंक|क्लिक|ಲಿಂಕ್|ಕ್ಲಿಕ್)/i.test(q)) {
    return t.linkHelp;
  }
  if (/(report|complaint|letter|police station|file|शिकायत|पत्र|ದೂರು|ಪತ್ರ)/i.test(q)) {
    return `${t.lostMoney}\n\n${t.reportNoLoss}`;
  }
  return t.general;
}

export default async function handler(req, res) {
  if (req.method === "OPTIONS") {
    res.statusCode = 204;
    return res.end();
  }
  if (req.method !== "POST") {
    return sendJson(res, 405, { error: "Method not allowed. Use POST." });
  }

  const maxReq = Number(process.env.RATE_LIMIT_CHAT_MAX || 40);
  const windowMs = Number(process.env.RATE_LIMIT_WINDOW_MS || 10 * 60 * 1000);
  const ip = getClientIp(req);
  const rl = checkRateLimit(`chat:${ip}`, maxReq, windowMs);
  if (!rl.allowed) {
    res.setHeader("Retry-After", String(rl.retryAfterSec));
    return sendJson(res, 429, {
      error: "Too many chat messages. Please wait a few minutes.",
      retryAfterSec: rl.retryAfterSec,
    });
  }

  let body;
  try {
    body = await readJsonBody(req);
  } catch {
    return sendJson(res, 400, { error: "Invalid JSON request body." });
  }

  const lang = ["en", "hi", "kn"].includes(body.lang) ? body.lang : "en";
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const context = body.context && typeof body.context === "object" ? body.context : null;
  const lastUser = [...messages].reverse().find((m) => m && m.role === "user");

  if (!lastUser || !String(lastUser.content || "").trim()) {
    return sendJson(res, 400, { error: "Please enter a question." });
  }

  // Hard server-side guardrail: never echo/process secrets; warn immediately!
  const sensitiveFound = containsSensitiveData(lastUser.content);
  if (sensitiveFound.length > 0) {
    const warn = {
      en: "⚠️ Please do NOT share your OTP, PIN, CVV, password, or card number here or with anyone else. I have NOT stored it. If you shared it with a suspicious sender, contact your bank immediately and call 1930.",
      hi: "⚠️ कृपया अपना ओटीपी, पिन, सीवीवी, पासवर्ड या कार्ड नंबर यहां या किसी के साथ साझा न करें। मैंने इसे सेव नहीं किया है। यदि किसी संदिग्ध व्यक्ति को बताया है तो तुरंत बैंक को सूचना दें और 1930 पर कॉल करें।",
      kn: "⚠️ ದಯವಿಟ್ಟು ನಿಮ್ಮ ಒಟಿಪಿ, ಪಿನ್, ಸಿವಿವಿ, ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಕಾರ್ಡ್ ಸಂಖ್ಯೆಯನ್ನು ಇಲ್ಲಿ ಅಥವಾ ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. ನಾನು ಇದನ್ನು ಸಂಗ್ರಹಿಸಿಲ್ಲ. ಅನುಮಾನಾಸ್ಪದ ವ್ಯಕ್ತಿಗೆ ನೀಡಿದ್ದರೆ ತಕ್ಷಣ ಬ್ಯಾಂಕ್‌ಗೆ ತಿಳಿಸಿ ಮತ್ತು 1930 ಗೆ ಕರೆ ಮಾಡಿ.",
    };
    return sendJson(res, 200, {
      reply: warn[lang] || warn.en,
      mode: "guardrail",
      sensitiveBlocked: true,
    });
  }

  const provider = getActiveProvider();
  if (provider) {
    try {
      const reply = await runChatReply({ provider, messages, lang, context });
      return sendJson(res, 200, { reply, mode: "ai", provider: provider.name });
    } catch (err) {
      console.warn("AI chat failed, using fallback assistant:", err?.message || "unknown error");
    }
  }

  return sendJson(res, 200, {
    reply: buildFallbackReply(lastUser.content, lang, context),
    mode: "basic_assistant",
  });
}
