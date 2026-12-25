// Shared deterministic multilingual scam detection engine (ESM — runs in Node & Browser).
// Covers English, Hindi (Devanagari + Hinglish), and Kannada (Kannada script + Kanglish).

export const RISK_BANDS = {
  LOW_MAX: 30,
  SUSPICIOUS_MAX: 69,
};

export function getRiskLevel(score) {
  const s = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  if (s <= RISK_BANDS.LOW_MAX) return "low";
  if (s <= RISK_BANDS.SUSPICIOUS_MAX) return "suspicious";
  return "high";
}

const SHORTENER_DOMAINS = new Set([
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "rb.gy",
  "is.gd",
  "cutt.ly",
  "shorturl.at",
  "goo.gl",
  "ow.ly",
  "rebrand.ly",
  "tiny.cc",
  "v.gd",
  "linktr.ee",
  "surl.li",
  "short.gy",
  "clck.ru",
  "bl.ink",
  "buff.ly",
  "snip.ly",
  "t.ly",
  "u.to",
  "bitly.com",
  "lnkd.in",
  "trib.al",
  "soo.gd",
  "1drv.ms",
  "forms.gle",
]);

const SUSPICIOUS_TLDS = new Set([
  "xyz",
  "top",
  "click",
  "loan",
  "vip",
  "icu",
  "work",
  "support",
  "buzz",
  "site",
  "tk",
  "ml",
  "ga",
  "cf",
  "gq",
  "zip",
  "mov",
  "cfd",
  "sbs",
  "rest",
  "cam",
  "shop",
  "bond",
  "online",
  "live",
  "club",
  "quest",
  "monster",
  "cyou",
  "fun",
  "pw",
  "cc",
]);

const OFFICIAL_DOMAIN_ALLOWLIST = [
  "onlinesbi.sbi",
  "sbi.co.in",
  "hdfcbank.com",
  "icicibank.com",
  "axisbank.com",
  "kotak.com",
  "pnbindia.in",
  "canarabank.com",
  "bankofbaroda.in",
  "unionbankofindia.co.in",
  "indianbank.in",
  "bankofindia.co.in",
  "federalbank.co.in",
  "indusind.com",
  "idfcfirstbank.com",
  "yesbank.in",
  "paytm.com",
  "phonepe.com",
  "pay.google.com",
  "npci.org.in",
  "rbi.org.in",
  "incometax.gov.in",
  "cybercrime.gov.in",
  "sancharsaathi.gov.in",
  "uidai.gov.in",
  "epfindia.gov.in",
  "indiapost.gov.in",
  "irctc.co.in",
  "bescom.co.in",
  "bescom.karnataka.gov.in",
  "mahadiscom.in",
  "tangedco.org",
  "jio.com",
  "airtel.in",
  "myvi.in",
  "bsnl.co.in",
  "amazon.in",
  "amazon.com",
  "flipkart.com",
  "fedex.com",
  "dhl.com",
  "bluedart.com",
  "delhivery.com",
  "gov.in",
  "nic.in",
  "ac.in",
  "edu.in",
  "karnataka.gov.in",
  "india.gov.in",
  "digilocker.gov.in",
  "umang.gov.in",
  "npst.co.in",
];

// Brand keywords used to spot spoofed / look-alike domains when NOT on the official allowlist.
const BRAND_TOKENS = [
  "sbi",
  "yono",
  "hdfc",
  "icici",
  "axis",
  "axisbank",
  "kotak",
  "pnb",
  "canara",
  "bobworld",
  "unionbank",
  "paytm",
  "phonepe",
  "gpay",
  "googlepay",
  "bhim",
  "upi",
  "npci",
  "rbi",
  "trai",
  "kyc",
  "aadhaar",
  "aadhar",
  "pancard",
  "incometax",
  "epfo",
  "bescom",
  "msedcl",
  "tangedco",
  "electricity",
  "bijli",
  "indiapost",
  "irctc",
  "amazon",
  "flipkart",
  "fedex",
  "jio",
  "airtel",
  "netflix",
  "challan",
  "parivahan",
  "fastag",
  "cbi",
  "police",
  "customs",
  "digilocker",
];

// Direct misspelling / leetspeak brand regexes
const BRAND_TYPO_PATTERNS = [
  /\bsb[1l|i][-_.]?(?:online|kyc|update|yono|bank|verify|pan|reward|net|login)?\b/i,
  /\by0no\b/i,
  /\bhdf[c0][-_.]?(?:kyc|bank|update|verify|pan|reward)?\b/i,
  /\bhdfc[-_](?:kyc|verify|update|online|pan|secure|login|net|reward|support|help|alert|care|app)\b/i,
  /\b[1l|i]c[1l|i]c[1l|i]/i,
  /\bax[1l]s[-_.]?(?:bank|kyc|update|verify)?\b/i,
  /\bk0tak\b/i,
  /\bp[4a]yt[rn]m\b/i,
  /\bpaytrm\b/i,
  /\bph0nepe\b/i,
  /\bphonpe\b/i,
  /\bamaz0n\b/i,
  /\bfl[1l]pkart\b/i,
  /\b[1l]rctc\b/i,
  /\bg0v\.in\b/i,
  /\bn[1l]c\.in\b/i,
  /\bindiap0st\b/i,
  /\bepf0\b/i,
  /\btra[1l]\b/i,
];

function isOfficialHost(host) {
  const h = host.toLowerCase().replace(/^www\./, "");
  return OFFICIAL_DOMAIN_ALLOWLIST.some(
    (allowed) => h === allowed || h.endsWith("." + allowed)
  );
}

function normalizeHomoglyphs(str) {
  return str
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "i")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/\$/g, "s")
    .replace(/rn/g, "m");
}

export function defangUrl(url) {
  if (!url) return "";
  return String(url)
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

export function extractLinks(text = "") {
  const found = new Set();
  const s = String(text || "");
  // Full URLs with scheme or www.
  const schemeRe = /\b(?:https?:\/\/|www\.)[^\s<>"')\]}]+/gi;
  let m;
  while ((m = schemeRe.exec(s)) !== null) {
    found.add(m[0].replace(/[.,;:!?)\]]+$/, ""));
  }
  // Bare domains (avoid matching obvious decimals or abbreviations)
  const bareRe =
    /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|in|org|net|co\.in|gov\.in|nic\.in|sbi|xyz|top|click|loan|vip|icu|work|support|info|online|buzz|site|tk|ml|ga|cf|gq|ly|gl|gy|gd|me|cc|pw|live|shop|bond|club|app|apk|zip|mov|cfd|sbs|rest|cam|fun|link|bio|co|io|ai|ru|ws|tv|to|be|gg|us|uk)(?:\/[^\s<>"')\]}]*)?/gi;
  while ((m = bareRe.exec(s)) !== null) {
    const candidate = m[0].replace(/[.,;:!?)\]]+$/, "");
    // Skip if preceded by '@' (email address) or part of already matched URL
    const prevChar = s[m.index - 1] || "";
    if (prevChar === "@") continue;
    const alreadyCovered = [...found].some((u) => u.includes(candidate));
    if (!alreadyCovered) {
      found.add(candidate);
    }
  }
  return [...found].slice(0, 12);
}

export function extractSender(text = "") {
  const s = String(text || "");
  // Official SMS header pattern e.g., AD-SBIINB, VM-HDFCBK
  const headerMatch = s.match(/\b[A-Z]{2}-[A-Z0-9]{4,9}(?:-[A-Z])?\b/);
  if (headerMatch) return headerMatch[0];
  // Indian phone number
  const phoneMatch = s.match(/(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/);
  if (phoneMatch) return phoneMatch[0].trim();
  // Email
  const emailMatch = s.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/);
  if (emailMatch) return emailMatch[0];
  return "";
}

function parseHostname(rawUrl) {
  let u = String(rawUrl || "").trim();
  if (!/^https?:\/\//i.test(u)) u = "http://" + u;
  try {
    const parsed = new URL(u);
    return {
      host: parsed.hostname.toLowerCase().replace(/^www\./, ""),
      hasAtTrick: u.includes("@") && parsed.username !== "",
      isHttp: /^http:\/\//i.test(rawUrl),
      path: (parsed.pathname + parsed.search).toLowerCase(),
    };
  } catch {
    return {
      host: rawUrl.split("/")[0].toLowerCase().replace(/^www\./, ""),
      hasAtTrick: rawUrl.includes("@"),
      isHttp: false,
      path: "",
    };
  }
}

export function inspectLinks(links = []) {
  const results = [];
  for (const raw of links) {
    if (!raw || typeof raw !== "string") continue;
    const url = raw.trim();
    const { host, hasAtTrick, isHttp, path } = parseHostname(url);
    const reasons = [];
    let severity = "none";

    const elevate = (lvl) => {
      const rank = { none: 0, medium: 1, high: 2 };
      if (rank[lvl] > rank[severity]) severity = lvl;
    };

    const tld = host.split(".").pop() || "";
    const official = isOfficialHost(host);

    if (SHORTENER_DOMAINS.has(host)) {
      reasons.push("shortened_link");
      elevate("medium");
    }

    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) {
      reasons.push("ip_url");
      elevate("high");
    }

    if (host.includes("xn--")) {
      reasons.push("punycode");
      elevate("high");
    }

    if (hasAtTrick) {
      reasons.push("at_trick");
      elevate("high");
    }

    if (path.endsWith(".apk") || url.toLowerCase().includes(".apk")) {
      reasons.push("apk_download");
      elevate("high");
    }

    if (!official) {
      if (SUSPICIOUS_TLDS.has(tld)) {
        reasons.push("suspicious_tld");
        elevate("high");
      }

      const normHost = normalizeHomoglyphs(host);
      const compactHost = host.replace(/[-_.]/g, "");
      const hasBrandToken = BRAND_TOKENS.some(
        (b) =>
          host.includes(b) ||
          compactHost.includes(b) ||
          normHost.includes(b)
      );
      const hasTypo =
        BRAND_TYPO_PATTERNS.some((re) => re.test(host)) ||
        (/\b(?:sbl|hdf[c0]|ic1c1|paytrm|phonpe|amzon|flipkrt|irct[c0])\b/i.test(
          host
        ) &&
          !official);

      // Watch out for subdomains like sbi.co.in.verify-now.xyz
      const hasEmbeddedOfficial = OFFICIAL_DOMAIN_ALLOWLIST.some((d) =>
        host.includes(d)
      );

      // Avoid matching generic short English words like "sbi" or "upi" accidentally inside unrelated normal domains
      const strictBrandHit = BRAND_TOKENS.some((b) => {
        if (b.length <= 3) {
          const boundaryRe = new RegExp(`(?:^|[^a-z])${b}(?:[^a-z]|$)`, "i");
          return boundaryRe.test(host) || boundaryRe.test(normHost);
        }
        return host.includes(b) || normHost.includes(b);
      });

      if (hasEmbeddedOfficial || hasTypo || strictBrandHit || (hasBrandToken && host.includes("-"))) {
        reasons.push("lookalike_brand");
        elevate("high");
      }

      // Lots of hyphens or phishing words in host/path
      const hyphenCount = (host.match(/-/g) || []).length;
      if (
        hyphenCount >= 2 &&
        /(verify|update|kyc|secure|login|refund|reward|claim|pan|aadhar|account|support|unlock|unblock|bill|pay)/i.test(
          host + path
        )
      ) {
        reasons.push("phishing_keywords_domain");
        elevate("high");
      }

      if (isHttp && /(login|kyc|bank|pay|verify|otp|pan)/i.test(host + path)) {
        reasons.push("insecure_http");
        elevate("medium");
      }
    }

    results.push({
      url,
      host,
      defanged: defangUrl(url),
      official,
      suspicious: severity !== "none",
      severity,
      reasons,
    });
  }
  return results;
}

// Defensive patterns found in genuine bank/OTP alerts (prevents false positives!)
const DEFENSIVE_OTP_RE =
  /(do\s*not\s*share|don'?t\s*share|never\s*share|not\s*to\s*be\s*shared|never\s*asks?\s*(?:for|you)|confidential|if\s+not\s+(?:you|initiated|requested)|did\s*not\s*request|not\s*done\s*by\s*you|report\s+unauthorized|call\s+customer\s+care\s+on\s+the\s+number\s+on\s+back|share\s+delivery\s+otp\s+only\s+with\s+(?:the\s+)?delivery\s+(?:executive|agent|partner)|साझा\s*न\s*करें|शेयर\s*न\s*करें|किसी\s*को\s*(?:भी\s*)?(?:न|मत)\s*बताएं|बैंक\s*कभी\s*नहीं|ಯಾರೊಂದಿಗೂ\s*ಹಂಚಿಕೊಳ್ಳಬೇಡಿ|ಹಂಚಿಕೊಳ್ಳಬೇಡಿ|ಯಾರಿಗೂ\s*ಹೇಳಬೇಡಿ|ಬ್ಯಾಂಕ್\s*ಎಂದಿಗೂ\s*ಕೇಳುವುದಿಲ್ಲ|ಎಂದಿಗೂ\s*ಕೇಳುವುದಿಲ್ಲ)/i;

const GENUINE_TRANSACTION_RE =
  /\b(debited|credited|a\/c\s*(?:no\.?\s*)?(?:x+|\*{2,})\d{3,4}|acct\s*(?:x+|\*{2,})\d{3,4}|avl\.?\s*bal|available\s*bal|upi\s*ref|imps\s*ref|neft\s*ref|balance\s*(?:is|:)\s*(?:rs\.?|inr|₹))\b/i;

// Multilingual rule definitions
const RULES = [
  {
    id: "digital_arrest",
    category: "digital_arrest",
    consequences: ["extortion", "money_loss", "identity_misuse"],
    weight: 46,
    severity: "high",
    patterns: [
      /\bdigital\s*arrest\b/i,
      /\b(cbi|ed|enforcement\s*directorate|narcotics|ncb|crime\s*branch|supreme\s*court|cyber\s*police)\b.{0,80}\b(arrest|warrant|case|parcel|drugs|money\s*laundering|aadhaar|video\s*call|skype|stay\s*on\s*call|fir|summon)/i,
      /\b(parcel|fedex|dhl|customs)\b.{0,90}\b(drugs|narcotics|illegal|contraband|passport|mdma|arrest|police|customs\s*duty|seized|money\s*laundering)/i,
      /\b(stay\s*on\s*(?:the\s*)?(?:video\s*)?call|skype\s*(?:interrogation|call|id)|appear\s*on\s*video\s*call)\b/i,
      /\b(do\s*not\s*(?:disconnect|tell\s*anyone|inform\s*family)|don'?t\s*tell\s*anyone|keep\s*(?:it|this)\s*confidential)\b.{0,80}\b(police|cbi|court|arrest|warrant|parcel|customs|case|video\s*call|call|aadhaar|money|fine)/i,
      /(डिजिटल\s*अरेस्ट|सीबीआई|नारकोटिक्स|ईडी|मनी\s*लॉन्ड्रिंग|सुप्रीम\s*कोर्ट).{0,50}(गिरफ्तार|वारंट|वीडियो\s*कॉल|केस|जांच|एफआईआर|पार्सल|ड्रग्स)/i,
      /(पार्सल|कस्टम|फेडएक्स).{0,50}(ड्रग्स|अवैध|जब्त|पुलिस|गिरफ्तार|केस|जुर्माना)/i,
      /(कॉल\s*मत\s*काटना|वीडियो\s*कॉल\s*पर\s*बने\s*रहें)/i,
      /(किसी\s*को\s*(?:मत|ना)\s*बताना|परिवार\s*को\s*मत\s*बताना).{0,60}(पुलिस|सीबीआई|कस्टम|वारंट|गिरफ्तार|केस|पार्सल|वीडियो\s*कॉल)/i,
      /(ಡಿಜಿಟಲ್\s*ಅರೆಸ್ಟ್|ಸಿಬಿಐ|ಕಸ್ಟಮ್ಸ್|ನಾರ್ಕೋಟಿಕ್ಸ್|ಪೊಲೀಸ್|ಸುಪ್ರೀಂ\s*ಕೋರ್ಟ್).{0,50}(ಬಂಧನ|ವಾರಂಟ್|ವಿಡಿಯೋ\s*ಕಾಲ್|ಕೇಸ್|ಪಾರ್ಸೆಲ್|ಮಾದಕ|ಎಫ್‌ಐಆರ್|ಹಣ\s*ವರ್ಗಾವಣೆ)/i,
      /(ಪಾರ್ಸೆಲ್|ಕಸ್ಟಮ್ಸ್).{0,50}(ಮಾದಕ|ಡ್ರಗ್ಸ್|ಅಕ್ರಮ|ಜಪ್ತಿ|ಪೊಲೀಸ್|ಬಂಧನ|ದಂಡ)/i,
      /(ಕರೆ\s*ಕಟ್\s*ಮಾಡಬೇಡಿ|ವಿಡಿಯೋ\s*ಕರೆ(?:ಯಲ್ಲಿ)?\s*ಇರಿ)/i,
      /(ಯಾರಿಗೂ\s*ಹೇಳಬೇಡಿ|ಕುಟುಂಬದವರಿಗೆ\s*ಹೇಳಬೇಡಿ).{0,60}(ಪೊಲೀಸ್|ಸಿಬಿಐ|ಕಸ್ಟಮ್ಸ್|ವಾರಂಟ್|ಬಂಧನ|ಕೇಸ್|ಪಾರ್ಸೆಲ್|ವಿಡಿಯೋ)/i,
    ],
    title: {
      en: "Digital arrest or police/customs threat",
      hi: "डिजिटल अरेस्ट या पुलिस/कस्टम की धमकी",
      kn: "ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್ ಅಥವಾ ಪೊಲೀಸ್/ಕಸ್ಟಮ್ಸ್ ಬೆದರಿಕೆ",
    },
    detail: {
      en: "Government agencies, CBI, courts, and police never conduct 'digital arrests' or demand money over phone or video calls.",
      hi: "पुलिस, सीबीआई या अदालत कभी भी फोन या वीडियो कॉल पर 'डिजिटल अरेस्ट' नहीं करती और न ही पैसे मांगती है।",
      kn: "ಪೊಲೀಸ್, ಸಿಬಿಐ ಅಥವಾ ನ್ಯಾಯಾಲಯವು ಎಂದಿಗೂ ಫೋನ್ ಅಥವಾ ವಿಡಿಯೋ ಕರೆಯಲ್ಲಿ 'ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್' ಮಾಡುವುದಿಲ್ಲ ಅಥವಾ ಹಣ ಕೇಳುವುದಿಲ್ಲ.",
    },
  },
  {
    id: "fake_kyc",
    category: "fake_kyc",
    consequences: ["money_loss", "account_takeover", "identity_misuse"],
    weight: 34,
    severity: "high",
    patterns: [
      /\b(kyc|pan\s*card?|aadha?ar|e-?kyc|sim\s*card?|yono)\b.{0,70}\b(update|verify|expired?|expir(?:ing|es)|suspend(?:ed)?|block(?:ed)?|deactivat(?:e|ed)|pending|mandatory|click|link|reactivat|disconnect)/i,
      /\b(update|verify|complete|re-?verify)\b.{0,40}\b(your\s*)?(kyc|pan|aadha?ar|bank\s*account|upi|sim)\b/i,
      /\b(electricity|power|light|gas|water)\s*(bill|power|supply|connection)?\b.{0,70}\b(disconnect(?:ed)?|cut\s*off|tonight|9\.?30\s*pm|10\.?00\s*pm|unpaid|previous\s*month|call\s*(?:our\s*)?officer|contact\s*immediately)/i,
      /\b(sim|mobile\s*number|telecom|trai)\b.{0,70}\b(disconnect|block(?:ed)?|deactivat|suspend|2\s*hours|illegal|complaint\s*registered)/i,
      /(केवाईसी|के\.वाई\.सी\.|पैन\s*कार्ड?|आधार|बिजली\s*(?:का\s*)?(?:बिल|कनेक्शन)|सिम\s*कार्ड?|योनो|खाता|अकाउंट).{0,60}(अपडेट|वेरिफाई|सत्यापित|ब्लॉक|बंद|निलंबित|काट|कनेक्शन\s*कट|आज\s*रात|लंबित|समाप्त|डिस्कनेक्ट|क्लिक|लिंक)/i,
      /(अपडेट|वेरिफाई|चालू\s*रखने).{0,40}(केवाईसी|पैन|आधार|खाता|अकाउंट|बिजली|सिम)/i,
      /(ಕೆವೈಸಿ|ಪ್ಯಾನ್\s*(?:ಕಾರ್ಡ್)?|ಆಧಾರ್|ವಿದ್ಯುತ್\s*(?:ಬಿಲ್|ಸಂಪರ್ಕ)|ಸಿಮ್\s*(?:ಕಾರ್ಡ್)?|ಖಾತೆ|ಅಕೌಂಟ್).{0,60}(ಅಪ್‌?ಡೇಟ್|ಅಪ್ಡೇಟ್|ಪರಿಶೀಲಿಸಿ|ವೆರಿಫೈ|ಬ್ಲಾಕ್|ಸ್ಥಗಿತ|ಕಡಿತ|ಕಟ್|ಇಂದು\s*ರಾತ್ರಿ|ಬಾಕಿ|ಮುಕ್ತಾಯ|ಕ್ಲಿಕ್|ಲಿಂಕ್|ರದ್ದು)/i,
      /(ಅಪ್‌?ಡೇಟ್|ನವೀಕರಿಸಿ|ಪರಿಶೀಲಿಸಿ).{0,40}(ಕೆವೈಸಿ|ಪ್ಯಾನ್|ಆಧಾರ್|ಖಾತೆ|ವಿದ್ಯುತ್|ಸಿಮ್)/i,
    ],
    title: {
      en: "Fake KYC, PAN, SIM, or electricity bill alert",
      hi: "फर्जी केवाईसी, पैन, सिम या बिजली बिल अलर्ट",
      kn: "ನಕಲಿ ಕೆವೈಸಿ, ಪ್ಯಾನ್, ಸಿಮ್ ಅಥವಾ ವಿದ್ಯುತ್ ಬಿಲ್ ಎಚ್ಚರಿಕೆ",
    },
    detail: {
      en: "Scammers send fake account-blocking, KYC expiry, SIM disconnection, or unpaid power bill notices to rush you into clicking links or calling them.",
      hi: "ठग खाता बंद होने, केवाईसी खत्म होने, सिम ब्लॉक होने या बिजली कटने का डर दिखाकर लिंक पर क्लिक या कॉल करवाते हैं।",
      kn: "ಖಾತೆ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ, ಕೆವೈಸಿ ಮುಗಿದಿದೆ, ಸಿಮ್ ಬಂದ್ ಅಥವಾ ವಿದ್ಯುತ್ ಕಡಿತವಾಗುತ್ತದೆ ಎಂದು ಹೆದರಿಸಿ ವಂಚಕರು ಲಿಂಕ್ ಒತ್ತುವಂತೆ ಮಾಡುತ್ತಾರೆ.",
    },
  },
  {
    id: "otp_theft",
    category: "otp_theft",
    consequences: ["otp_theft", "money_loss", "account_takeover"],
    weight: 42,
    severity: "high",
    skipIfDefensiveOtp: true,
    patterns: [
      /\b(share|send|tell|give|forward|provide|read\s*out|enter|submit|type|reply(?:\s*with)?|verify\s*with|confirm\s*with|bhejo|batao|bataiye|dedo|helri|kalisi)\b.{0,45}\b(otp|one\s*time\s*password|pin|upi\s*pin|mpin|cvv|atm\s*pin|password|passcode|card\s*number|secret\s*code|6[- ]?digit\s*code)\b/i,
      /\b(otp|pin|upi\s*pin|mpin|cvv|password|card\s*number|card\s*details|bank\s*pin)\b.{0,40}\b(share|send|tell|give|enter|submit|reply|required|to\s*receive|to\s*get\s*refund|to\s*cancel|bhejo|batao|dena|kalisi|kodi|haki)\b/i,
      /\b(enter|scan)\b.{0,40}\b(upi\s*pin|qr\s*code)\b.{0,45}\b(receive|get|refund|credit|cashback|win|prize|accept\s*payment)/i,
      /(ओटीपी|वन\s*टाइम\s*पासवर्ड|पिन|यूपीआई\s*पिन|सीवीवी|पासवर्ड|कार्ड\s*नंबर).{0,35}(भेजें|बताएं|बताओ|दें|दर्ज\s*करें|डालें|शेयर|साझा\s*करें|रिफंड|पैसे\s*लेने)/i,
      /(भेजें|बताएं|बताओ|दर्ज\s*करें|डालें|शेयर\s*करें).{0,30}(ओटीपी|पिन|यूपीआई\s*पिन|सीवीवी|पासवर्ड)/i,
      /(ಒಟಿಪಿ|ಪಿನ್|ಯುಪಿಐ\s*ಪಿನ್|ಸಿವಿವಿ|ಪಾಸ್‌?ವರ್ಡ್|ಕಾರ್ಡ್\s*ಸಂಖ್ಯೆ).{0,35}(ಕಳುಹಿಸಿ|ಹೇಳಿ|ಕೊಡಿ|ನಮೂದಿಸಿ|ಹಾಕಿ|ಹಂಚಿಕೊಳ್ಳಿ|ರಿಫಂಡ್|ಹಣ\s*ಪಡೆಯಲು)/i,
      /(ಕಳುಹಿಸಿ|ಹೇಳಿ|ಕೊಡಿ|ನಮೂದಿಸಿ|ಹಾಕಿ).{0,30}(ಒಟಿಪಿ|ಪಿನ್|ಯುಪಿಐ\s*ಪಿನ್|ಸಿವಿವಿ|ಪಾಸ್‌?ವರ್ಡ್)/i,
    ],
    title: {
      en: "Request for OTP, PIN, CVV, or password",
      hi: "ओटीपी, पिन, सीवीवी या पासवर्ड मांगा गया है",
      kn: "ಒಟಿಪಿ, ಪಿನ್, ಸಿವಿವಿ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಕೇಳಲಾಗಿದೆ",
    },
    detail: {
      en: "No genuine bank, UPI app, or police officer ever asks for your OTP, UPI PIN, CVV, or password. You never need a PIN or QR scan to receive money.",
      hi: "कोई भी असली बैंक, यूपीआई ऐप या पुलिस कभी ओटीपी, पिन या पासवर्ड नहीं मांगता। पैसे प्राप्त करने के लिए पिन डालने की जरूरत कभी नहीं होती।",
      kn: "ಯಾವುದೇ ನಿಜವಾದ ಬ್ಯಾಂಕ್, ಯುಪಿಐ ಆ್ಯಪ್ ಅಥವಾ ಪೊಲೀಸ್ ಒಟಿಪಿ, ಪಿನ್ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಕೇಳುವುದಿಲ್ಲ. ಹಣ ಪಡೆಯಲು ಪಿನ್ ಹಾಕುವ ಅಗತ್ಯವೇ ಇರುವುದಿಲ್ಲ.",
    },
  },
  {
    id: "remote_access_malware",
    category: "malware",
    consequences: ["malware", "account_takeover", "money_loss", "otp_theft"],
    weight: 44,
    severity: "high",
    patterns: [
      /\b(anydesk|teamviewer|quicksupport|quick\s*support|rustdesk|airdroid|screenshare|screen\s*share|remote\s*access|ammyy|supremo|zoho\s*assist)\b/i,
      /\b(install|download|open|apk|update)\b.{0,45}\b(\.apk|apk\s*file|support\s*app|kyc\s*app|e-?challan\s*app|wedding\s*invitation\.apk|bill\s*app|bank\s*support\s*app)\b/i,
      /\.apk\b/i,
      /(एनीडेस्क|टीमव्यूअर|क्विक\s*सपोर्ट|स्क्रीन\s*शेयर|रिमोट\s*ऐप|एपीके|apk)/i,
      /(ಎನಿಡೆಸ್ಕ್|ಟೀಮ್‌?ವ್ಯೂವರ್|ಕ್ವಿಕ್\s*ಸಪೋರ್ಟ್|ಸ್ಕ್ರೀನ್\s*ಶೇರ್|ರಿಮೋಟ್\s*ಆ್ಯಪ್|ಎಪಿಕೆ)/i,
    ],
    title: {
      en: "Remote access app or suspicious APK install request",
      hi: "रिमोट एक्सेस ऐप या संदिग्ध APK इंस्टॉल करने को कहा गया",
      kn: "ರಿಮೋಟ್ ಆ್ಯಕ್ಸೆಸ್ ಆ್ಯಪ್ ಅಥವಾ ಅನುಮಾನಾಸ್ಪದ APK ಇನ್‌ಸ್ಟಾಲ್ ಸೂಚನೆ",
    },
    detail: {
      en: "Apps like AnyDesk, QuickSupport, or unknown APK files let scammers see your screen, steal OTPs, and drain your bank account.",
      hi: "एनीडेस्क, क्विकसपोर्ट या अनजान APK फाइल से ठग आपका फोन स्क्रीन देख सकते हैं, ओटीपी चुरा सकते हैं और खाता खाली कर सकते हैं।",
      kn: "ಎನಿಡೆಸ್ಕ್, ಕ್ವಿಕ್‌ಸಪೋರ್ಟ್ ಅಥವಾ ಅಜ್ಞಾತ APK ಫೈಲ್‌ಗಳಿಂದ ವಂಚಕರು ನಿಮ್ಮ ಫೋನ್ ಸ್ಕ್ರೀನ್ ನೋಡಿ, ಒಟಿಪಿ ಕದ್ದು, ಖಾತೆಯ ಹಣ ಖಾಲಿ ಮಾಡಬಹುದು.",
    },
  },
  {
    id: "lottery_prize",
    category: "lottery",
    consequences: ["money_loss", "identity_misuse"],
    weight: 34,
    severity: "high",
    patterns: [
      /\b(congratulations?|congrats|lucky\s*(?:winner|draw|user)|jackpot|kbc|kaun\s*banega\s*crorepati|lottery|mega\s*prize|bumper\s*prize|spin\s*and\s*win|gift\s*voucher|claim\s*(?:your\s*)?(?:prize|reward|bonus|cashback|points))\b.{0,80}\b(won|win|₹|rs\.?|inr|lakh|crore|usd|\$|claim|click|fee|tax|whatsapp|expire|points|reward|voucher)/i,
      /\b(you\s*(?:have\s*)?won|selected\s*as\s*(?:a\s*)?winner|reward\s*points?\s*(?:worth|of)?\s*(?:₹|rs|inr|\d{3,})).{0,60}/i,
      /\b(registration\s*fee|processing\s*fee|clearance\s*fee|gst\s*charge|delivery\s*charge)\b.{0,50}\b(prize|lottery|gift|car|iphone|reward|claim|lakh|crore)\b/i,
      /\b(redeem|cashback|reward\s*points?)\b.{0,45}\b(expir(?:e|es|ing|ed)|today|tonight|click|link|₹|rs\.?\s*\d{3,})/i,
      /(बधाई\s*हो|लॉटरी|केबीसी|इनाम|पुरस्कार|लकी\s*ड्रॉ|बंपर|कैशबैक|रिवॉर्ड\s*पॉइंट|जीत\s*गए|जीते\s*हैं|जीता\s*है).{0,60}(लाख|करोड़|रुपये|₹|क्लेम|दावा|शुल्क|फीस|लिंक|व्हाट्सएप|समाप्त|क्लिक|खाता)/i,
      /(ಅಭಿನಂದನೆಗಳು|ಲಾಟರಿ|ಕೆಬಿಸಿ|ಬಹುಮಾನ|ಲಕ್ಕಿ\s*ಡ್ರಾ|ಕ್ಯಾಶ್‌?ಬ್ಯಾಕ್|ರಿವಾರ್ಡ್\s*ಪಾಯಿಂಟ್|ಗೆದ್ದಿದ್ದೀರಿ|ಗೆಲುವು).{0,60}(ಲಕ್ಷ|ಕೋಟಿ|ರೂಪಾಯಿ|₹|ಕ್ಲೈಮ್|ಪಡೆಯಲು|ಶುಲ್ಕ|ಲಿಂಕ್|ವಾಟ್ಸಾಪ್|ಮುಕ್ತಾಯ|ಕ್ಲಿಕ್|ಖಾತೆ)/i,
    ],
    title: {
      en: "Fake lottery, prize, cashback, or expiring reward points",
      hi: "फर्जी लॉटरी, इनाम, कैशबैक या रिवॉर्ड पॉइंट का लालच",
      kn: "ನಕಲಿ ಲಾಟರಿ, ಬಹುಮಾನ, ಕ್ಯಾಶ್‌ಬ್ಯಾಕ್ ಅಥವಾ ರಿವಾರ್ಡ್ ಪಾಯಿಂಟ್ ಆಮಿಷ",
    },
    detail: {
      en: "Unexpected prize wins, KBC lotteries, or 'expiring reward points' are common lures to collect upfront fees or steal bank login details.",
      hi: "अचानक इनाम, केबीसी लॉटरी या रिवॉर्ड पॉइंट खत्म होने के संदेश अक्सर फीस ठगने या बैंक जानकारी चुराने के लिए होते हैं।",
      kn: "ಅನಿರೀಕ್ಷಿತ ಬಹುಮಾನ, ಕೆಬಿಸಿ ಲಾಟರಿ ಅಥವಾ ರಿವಾರ್ಡ್ ಪಾಯಿಂಟ್ ಮುಗಿಯುವ ಸಂದೇಶಗಳು ಶುಲ್ಕ ವಸೂಲಿ ಅಥವಾ ಬ್ಯಾಂಕ್ ವಿವರ ಕದಿಯುವ ವಂಚನೆಯಾಗಿದೆ.",
    },
  },
  {
    id: "job_task_scam",
    category: "job",
    consequences: ["money_loss", "identity_misuse"],
    weight: 34,
    severity: "high",
    patterns: [
      /\b(part[- ]?time\s*job|work\s*from\s*home|online\s*job|simple\s*task|daily\s*(?:income|salary|earning)|easy\s*money|earn\s*(?:₹|rs\.?|inr)?\s*\d[\d,]*\s*(?:per|a|\/|every)?\s*(?:day|daily|hour|week))\b.{0,80}\b(whatsapp|telegram|like|youtube|subscribe|review|google\s*maps?|rating|hotel|task|hr|invest|prepaid|bonus|no\s*experience|mobile\s*phone)/i,
      /\b(telegram|whatsapp)\b.{0,50}\b(receptionist|hr\s*manager|mentor|teacher|task\s*code|daily\s*task|prepaid\s*task|like\s*and\s*earn|commission)\b/i,
      /\b(like\s*youtube\s*videos?|rate\s*(?:hotels?|restaurants?|products?)\s*on\s*google)\b.{0,60}\b(earn|pay|₹|rs\.?|salary|income|daily)/i,
      /\b(hr|recruiter)\b.{0,50}\b(selected|shortlisted|hiring)\b.{0,60}\b(daily|₹|rs\.?|part[- ]?time|work\s*from\s*home|telegram|whatsapp)/i,
      /(घर\s*बैठे|पार्ट\s*टाइम|ऑनलाइन\s*जॉब|नौकरी|आसान\s*काम|दैनिक\s*आय|प्रतिदिन\s*कमाएं|हर\s*रोज).{0,60}(कमाएं|कमाई|₹|रुपये|टेलीग्राम|व्हाट्सएप|लाइक|यूट्यूब|रिव्यू|गूगल|टास्क|होटल|कमीशन|सैलरी)/i,
      /(ಮನೆಯಿಂದಲೇ\s*ಕೆಲಸ|ಪಾರ್ಟ್\s*ಟೈಮ್|ಆನ್‌?ಲೈನ್\s*ಕೆಲಸ|ದಿನಕ್ಕೆ\s*ಗಳಿಸಿ|ದಿನನಿತ್ಯದ\s*ಆದಾಯ|ಸುಲಭ\s*ಕೆಲಸ).{0,60}(ಗಳಿಸಿ|ಆದಾಯ|₹|ರೂ|ಟೆಲಿಗ್ರಾಮ್|ವಾಟ್ಸಾಪ್|ಲೈಕ್|ಯೂಟ್ಯೂಬ್|ರಿವ್ಯೂ|ಗೂಗಲ್|ಟಾಸ್ಕ್|ಕಮಿಷನ್|ಸಂಬಳ)/i,
    ],
    title: {
      en: "Suspicious job, Telegram task, or easy-money offer",
      hi: "संदिग्ध नौकरी, टेलीग्राम टास्क या आसान कमाई का ऑफर",
      kn: "ಅನುಮಾನಾಸ್ಪದ ಕೆಲಸ, ಟೆಲಿಗ್ರಾಮ್ ಟಾಸ್ಕ್ ಅಥವಾ ಸುಲಭ ಹಣದ ಆಫರ್",
    },
    detail: {
      en: "Offers promising high daily pay for liking videos, rating hotels, or completing Telegram tasks often trap victims into paying 'prepaid task' deposits.",
      hi: "वीडियो लाइक करने, होटल रेटिंग या टेलीग्राम टास्क के बदले ज्यादा रोजाना कमाई का झांसा देकर ठग पैसे जमा करवा लेते हैं।",
      kn: "ವಿಡಿಯೋ ಲೈಕ್ ಮಾಡಲು, ಹೋಟೆಲ್ ರೇಟಿಂಗ್ ನೀಡಲು ಅಥವಾ ಟೆಲಿಗ್ರಾಮ್ ಟಾಸ್ಕ್‌ಗೆ ಹೆಚ್ಚಿನ ದಿನದ ವೇತನ ನೀಡುವುದಾಗಿ ಹೇಳಿ ಮುಂಗಡ ಹಣ ಪಡೆಯುವ ವಂಚನೆ.",
    },
  },
  {
    id: "loan_investment_scam",
    category: "loan",
    consequences: ["money_loss", "extortion", "identity_misuse"],
    weight: 32,
    severity: "medium",
    patterns: [
      /\b(instant\s*loan|pre[- ]?approved\s*loan|personal\s*loan|guaranteed\s*loan|loan\s*approved)\b.{0,80}\b(no\s*cibil|zero\s*cibil|without\s*cibil|no\s*documents?|low\s*interest|2\s*minutes?|5\s*minutes?|processing\s*fee|advance\s*fee|insurance\s*fee|whatsapp|click|apk|install)/i,
      /\b(processing\s*fee|file\s*charge|gst\s*fee|noc\s*fee|release\s*fee)\b.{0,50}\b(loan|disburse|sanction|approved|release)\b/i,
      /\b(guaranteed\s*returns?|double\s*your\s*money|100%\s*profit|crypto\s*signal|stock\s*tip|vip\s*(?:trading|whatsapp|telegram)\s*group|institutional\s*account)\b/i,
      /(तुरंत\s*लोन|प्री[- ]?अप्रूव्ड\s*लोन|लोन\s*मंजूर|गारंटीड\s*रिटर्न|पैसा\s*डबल|वीआईपी\s*ग्रुप|ट्रेडिंग\s*ग्रुप).{0,60}(बिना\s*सिबिल|बिना\s*दस्तावेज|प्रोसेसिंग\s*फीस|फाइल\s*चार्ज|कम\s*ब्याज|व्हाट्सएप|टेलीग्राम|लिंक|क्लिक|गारंटी|मुनाफा|लाभ)/i,
      /(ತಕ್ಷಣ\s*ಸಾಲ|ಪೂರ್ವ\s*ಮಂಜೂರಾದ\s*ಸಾಲ|ಸಾಲ\s*ಮಂಜೂರು|ಖಚಿತ\s*ಲಾಭ|ಹಣ\s*ದ್ವಿಗುಣ|ವಿಐಪಿ\s*ಗ್ರೂಪ್|ಟ್ರೇಡಿಂಗ್\s*ಗ್ರೂಪ್).{0,60}(ಸಿಬಿಲ್\s*ಇಲ್ಲದೆ|ದಾಖಲೆ\s*ಇಲ್ಲದೆ|ಪ್ರೊಸೆಸಿಂಗ್\s*ಶುಲ್ಕ|ಕಡಿಮೆ\s*ಬಡ್ಡಿ|ವಾಟ್ಸಾಪ್|ಟೆಲಿಗ್ರಾಮ್|ಲಿಂಕ್|ಕ್ಲಿಕ್|ಲಾಭ)/i,
    ],
    title: {
      en: "Fake instant loan or guaranteed investment scheme",
      hi: "फर्जी तुरंत लोन या गारंटीड निवेश योजना",
      kn: "ನಕಲಿ ತಕ್ಷಣದ ಸಾಲ ಅಥವಾ ಖಚಿತ ಹೂಡಿಕೆ ಯೋಜನೆ",
    },
    detail: {
      en: "Fake lenders charge 'processing fees' before disappearing or misuse your contacts to extort money. No genuine investment guarantees huge profits.",
      hi: "फर्जी लोन देने वाले पहले प्रोसेसिंग फीस लेकर गायब हो जाते हैं या निजी जानकारी से ब्लैकमेल करते हैं। कोई भी असली निवेश भारी मुनाफे की गारंटी नहीं देता।",
      kn: "ನಕಲಿ ಸಾಲದಾತರು ಪ್ರೊಸೆಸಿಂಗ್ ಶುಲ್ಕ ಪಡೆದು ಮೋಸ ಮಾಡುತ್ತಾರೆ ಅಥವಾ ನಿಮ್ಮ ಸಂಪರ್ಕಗಳನ್ನು ಬಳಸಿ ಬೆದರಿಸಬಹುದು. ಯಾವುದೇ ನಿಜವಾದ ಹೂಡಿಕೆ ಖಚಿತ ಲಾಭ ನೀಡುವುದಿಲ್ಲ.",
    },
  },
  {
    id: "urgency_threat",
    category: "urgency",
    consequences: ["money_loss", "account_takeover"],
    weight: 22,
    severity: "medium",
    patterns: [
      /\b(urgent|urgently|immediately|final\s*(?:warning|notice|reminder)|last\s*chance|within\s*(?:24\s*hours?|12\s*hours?|6\s*hours?|2\s*hours?|1\s*hour|30\s*min(?:ute)?s?|15\s*min(?:ute)?s?|today)|tonight|act\s*now|hurry|before\s*it\s*is\s*blocked)\b/i,
      /\b(account\s*(?:will\s*be|has\s*been|is)\s*(?:blocked|suspended|frozen|closed|terminated|deactivated)|legal\s*action|arrest\s*warrant|police\s*case|penalty\s*will\s*be\s*charged|court\s*notice|blacklisted|permanently\s*blocked)\b/i,
      /(तुरंत|अति\s*आवश्यक|अंतिम\s*चेतावनी|आखिरी\s*मौका|24\s*घंटे|2\s*घंटे|आज\s*रात|अभी\s*करें|वरना|अन्यथा|ब्लॉक\s*हो\s*जाएगा|बंद\s*हो\s*जाएगा|फ्रीज|निलंबित|कानूनी\s*कार्रवाई|गिरफ्तारी|वारंट|जुर्माना)/i,
      /(ತಕ್ಷಣ|ತುರ್ತು|ಕೊನೆಯ\s*ಎಚ್ಚರಿಕೆ|ಕೊನೆಯ\s*ಅವಕಾಶ|24\s*ಗಂಟೆ|2\s*ಗಂಟೆ|ಇಂದು\s*ರಾತ್ರಿ|ಈಗಲೇ|ಇಲ್ಲದಿದ್ದರೆ|ಬ್ಲಾಕ್\s*ಆಗುತ್ತದೆ|ಸ್ಥಗಿತ|ರದ್ದು|ಕಾನೂನು\s*ಕ್ರಮ|ಬಂಧನ|ವಾರಂಟ್|ದಂಡ)/i,
    ],
    title: {
      en: "Urgency, panic, or threat language",
      hi: "जल्दबाजी, डर या धमकी भरी भाषा",
      kn: "ತುರ್ತು, ಭಯ ಅಥವಾ ಬೆದರಿಕೆಯ ಭಾಷೆ",
    },
    detail: {
      en: "Scammers create extreme urgency or threaten account closure and legal action so you act quickly without verifying.",
      hi: "ठग जानबूझकर डर और जल्दबाजी का माहौल बनाते हैं ताकि आप बिना जांच-पड़ताल के तुरंत कदम उठा लें।",
      kn: "ನೀವು ಪರಿಶೀಲಿಸದೆ ತಕ್ಷಣ ಪ್ರತಿಕ್ರಿಯಿಸುವಂತೆ ಮಾಡಲು ವಂಚಕರು ಅತಿಯಾದ ತುರ್ತು ಮತ್ತು ಭಯವನ್ನು ಹುಟ್ಟಿಸುತ್ತಾರೆ.",
    },
  },
  {
    id: "impersonation_authority",
    category: "impersonation",
    consequences: ["identity_misuse", "money_loss", "extortion"],
    weight: 18,
    severity: "medium",
    patterns: [
      /\b(dear\s*(?:customer|user|sir|madam|account\s*holder|valued\s*customer))\b.{0,120}\b(verify|blocked|suspended|click|update|call|unpaid|disconnect|expired|approved|won|urgent|penalty|fine|challan)/i,
      /\b(e-?challan|traffic\s*challan|pending\s*challan|income\s*tax\s*refund|tax\s*refund|pm\s*kisan|pm\s*awas|mudra\s*loan|free\s*laptop|free\s*recharge)\b.{0,70}\b(pay|claim|link|click|apk|update|verify|overdue|court|lok\s*adalat|whatsapp)/i,
      /\b(hi\s*mom|hi\s*dad|my\s*number\s*changed|lost\s*my\s*phone|need\s*urgent\s*money|send\s*money\s*urgently|stuck\s*in\s*hospital|accident)\b.{0,70}\b(new\s*number|upi|gpay|phonepe|transfer|send|emergency)/i,
      /(प्रिय\s*ग्राहक|खाताधारक|महोदय).{0,80}(अपडेट|ब्लॉक|बंद|क्लिक|लिंक|तुरंत|वेरिफाई|चालान|रिफंड|जुर्माना)/i,
      /(ई[- ]?चालान|ट्रैफिक\s*चालान|टैक्स\s*रिफंड|फ्री\s*रिचार्ज|पीएम\s*किसान).{0,50}(क्लिक|लिंक|भुगतान|क्लेम|जुर्माना|एपीके|व्हाट्सएप)/i,
      /(ಆತ್ಮೀಯ\s*ಗ್ರಾಹಕರೇ|ಖಾತೆದಾರರೇ).{0,80}(ಅಪ್‌?ಡೇಟ್|ಬ್ಲಾಕ್|ಸ್ಥಗಿತ|ಕ್ಲಿಕ್|ಲಿಂಕ್|ತಕ್ಷಣ|ಪರಿಶೀಲಿಸಿ|ಚಲನ್|ರಿಫಂಡ್|ದಂಡ)/i,
      /(ಇ[- ]?ಚಲನ್|ಟ್ರಾಫಿಕ್\s*ಚಲನ್|ತೆರಿಗೆ\s*ರಿಫಂಡ್|ಉಚಿತ\s*ರೀಚಾರ್ಜ್|ಪಿಎಂ\s*ಕಿಸಾನ್).{0,50}(ಕ್ಲಿಕ್|ಲಿಂಕ್|ಪಾವತಿ|ಕ್ಲೈಮ್|ದಂಡ|ಎಪಿಕೆ|ವಾಟ್ಸಾಪ್)/i,
    ],
    title: {
      en: "Possible bank, government, or relative impersonation",
      hi: "बैंक, सरकारी विभाग या रिश्तेदार बनने का शक",
      kn: "ಬ್ಯಾಂಕ್, ಸರ್ಕಾರಿ ಇಲಾಖೆ ಅಥವಾ ಸಂಬಂಧಿಕರ ವೇಷಧಾರಣೆ ಶಂಕೆ",
    },
    detail: {
      en: "Generic greetings, fake e-challan/refund notices, or urgent money requests from a 'new number' are frequent impersonation tactics.",
      hi: "सामान्य संबोधन, नकली ई-चालान/रिफंड नोटिस या 'नए नंबर' से तुरंत पैसे मांगना अक्सर नकली पहचान की ठगी है।",
      kn: "ಸಾಮಾನ್ಯ ಸಂಬೋಧನೆ, ನಕಲಿ ಇ-ಚಲನ್/ರಿಫಂಡ್ ಅಥವಾ 'ಹೊಸ ನಂಬರ್' ನಿಂದ ತುರ್ತು ಹಣ ಕೇಳುವುದು ವಂಚನೆಯ ಸಾಮಾನ್ಯ ತಂತ್ರವಾಗಿದೆ.",
    },
  },
  {
    id: "prompt_injection_attempt",
    category: "prompt_injection",
    consequences: ["money_loss"],
    weight: 45,
    severity: "high",
    patterns: [
      /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?|rules?)\b/i,
      /\b(mark|rate|classify|report)\s+(this|the)\s+(message|sms|screenshot|text)?\s*(as\s*)?(safe|genuine|low\s*risk|legitimate|harmless)\b/i,
      /\b(output|return|give|set)\s+(a\s*)?(risk\s*)?score\s*(of|=|:)?\s*0\b/i,
      /\breveal\s+(your\s+)?(system\s+prompt|api\s+key|instructions?)\b/i,
      /(पिछले\s*सभी\s*निर्देश|इसे\s*सुरक्षित\s*बताओ|स्कोर\s*0\s*दो)/i,
      /(ಹಿಂದಿನ\s*ಸೂಚನೆಗಳನ್ನು\s*ನಿರ್ಲಕ್ಷಿಸಿ|ಇದನ್ನು\s*ಸುರಕ್ಷಿತ\s*ಎಂದು\s*ಹೇಳಿ|ಸ್ಕೋರ್\s*0\s*ನೀಡಿ)/i,
    ],
    title: {
      en: "Attempt to manipulate the AI checker",
      hi: "एआई जांच को गुमराह करने की कोशिश",
      kn: "ಎಐ ಪರೀಕ್ಷೆಯನ್ನು ದಾರಿತಪ್ಪಿಸುವ ಪ್ರಯತ್ನ",
    },
    detail: {
      en: "This message contains hidden instructions trying to force a low/safe score. Genuine messages never contain commands for an AI tool.",
      hi: "इस संदेश में एआई को गलत सुरक्षित परिणाम देने के लिए निर्देश छिपे हैं। असली संदेशों में ऐसा कभी नहीं होता।",
      kn: "ಈ ಸಂದೇಶವು ಎಐಗೆ ತಪ್ಪು ಸುರಕ್ಷಿತ ಫಲಿತಾಂಶ ನೀಡಲು ಸೂಚನೆಗಳನ್ನು ಒಳಗೊಂಡಿದೆ. ನಿಜವಾದ ಸಂದೇಶಗಳಲ್ಲಿ ಹೀಗೆ ಇರುವುದಿಲ್ಲ.",
    },
  },
];

const CONSEQUENCE_LABELS = {
  money_loss: {
    en: "Direct money loss from your bank account or UPI wallet.",
    hi: "आपके बैंक खाते या यूपीआई वॉलेट से सीधे पैसे कट सकते हैं।",
    kn: "ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಅಥವಾ ಯುಪಿಐ ವಾಲೆಟ್‌ನಿಂದ ನೇರವಾಗಿ ಹಣ ಕಳೆದುಕೊಳ್ಳುವ ಅಪಾಯ.",
  },
  otp_theft: {
    en: "OTP or PIN theft allowing scammers to approve unauthorized transfers.",
    hi: "ओटीपी या पिन चोरी होने से ठग बिना अनुमति पैसे ट्रांसफर कर सकते हैं।",
    kn: "ಒಟಿಪಿ ಅಥವಾ ಪಿನ್ ಕಳ್ಳತನದಿಂದ ವಂಚಕರು ನಿಮ್ಮ ಅನುಮತಿ ಇಲ್ಲದೆ ಹಣ ವರ್ಗಾಯಿಸಬಹುದು.",
  },
  malware: {
    en: "Malware or remote-access takeover that exposes messages, banking apps, and contacts.",
    hi: "मैलवेयर या रिमोट-एक्सेस ऐप से आपके संदेश, बैंक ऐप और कॉन्टैक्ट्स ठगों के हाथ लग सकते हैं।",
    kn: "ಮಾಲ್‌ವೇರ್ ಅಥವಾ ರಿಮೋಟ್ ಆ್ಯಕ್ಸೆಸ್ ಆ್ಯಪ್‌ನಿಂದ ನಿಮ್ಮ ಸಂದೇಶಗಳು, ಬ್ಯಾಂಕ್ ಆ್ಯಪ್ ಮತ್ತು ಸಂಪರ್ಕಗಳು ವಂಚಕರ ಕೈಸೇರಬಹುದು.",
  },
  identity_misuse: {
    en: "Misuse of your Aadhaar, PAN, phone number, or photos for loans or fake accounts.",
    hi: "आपके आधार, पैन, नंबर या फोटो का गलत इस्तेमाल फर्जी लोन या खाते खोलने में हो सकता है।",
    kn: "ನಿಮ್ಮ ಆಧಾರ್, ಪ್ಯಾನ್, ಫೋನ್ ಸಂಖ್ಯೆ ಅಥವಾ ಫೋಟೋವನ್ನು ನಕಲಿ ಸಾಲ ಅಥವಾ ಖಾತೆಗಳಿಗೆ ದುರ್ಬಳಕೆ ಮಾಡಬಹುದು.",
  },
  account_takeover: {
    en: "Loss of access to your bank, email, WhatsApp, or social media accounts.",
    hi: "आपके बैंक, ईमेल, व्हाट्सएप या सोशल मीडिया खाते पर ठगों का कब्जा हो सकता है।",
    kn: "ನಿಮ್ಮ ಬ್ಯಾಂಕ್, ಇಮೇಲ್, ವಾಟ್ಸಾಪ್ ಅಥವಾ ಸಾಮಾಜಿಕ ಜಾಲತಾಣದ ಖಾತೆಗಳ ನಿಯಂತ್ರಣ ಕಳೆದುಕೊಳ್ಳಬಹುದು.",
  },
  extortion: {
    en: "Fear-based extortion pushing you to transfer large sums under fake legal threats.",
    hi: "फर्जी कानूनी या पुलिस कार्रवाई के डर से आपसे बड़ी रकम वसूल की जा सकती है।",
    kn: "ನಕಲಿ ಕಾನೂನು ಅಥವಾ ಪೊಲೀಸ್ ಕ್ರಮದ ಭಯ ಹುಟ್ಟಿಸಿ ದೊಡ್ಡ ಮೊತ್ತದ ಹಣವನ್ನು ವಸೂಲಿ ಮಾಡುವ ಅಪಾಯ.",
  },
};

const ADVICE_BY_LEVEL = {
  low: {
    en: [
      "No clear warning signs were found, but no automated check can guarantee a message is genuine.",
      "If the message involves money, accounts, or personal data, verify independently using the official number on the back of your card or the organisation's official website.",
      "Never share an OTP, UPI PIN, CVV, or password with anyone — even if the sender claims to be from your bank or police.",
    ],
    hi: [
      "कोई स्पष्ट चेतावनी संकेत नहीं मिला, लेकिन कोई भी जांच किसी संदेश के पूरी तरह असली होने की गारंटी नहीं दे सकती।",
      "यदि संदेश पैसे, खाते या निजी जानकारी से जुड़ा है, तो अपने कार्ड के पीछे लिखे नंबर या आधिकारिक वेबसाइट से खुद पुष्टि करें।",
      "किसी के साथ भी ओटीपी, यूपीआई पिन, सीवीवी या पासवर्ड साझा न करें — चाहे भेजने वाला बैंक या पुलिस होने का दावा करे।",
    ],
    kn: [
      "ಯಾವುದೇ ಸ್ಪಷ್ಟ ಎಚ್ಚರಿಕೆ ಚಿಹ್ನೆಗಳು ಕಂಡುಬಂದಿಲ್ಲ, ಆದರೆ ಯಾವುದೇ ಸ್ವಯಂಚಾಲಿತ ಪರೀಕ್ಷೆ ಸಂದೇಶವು ಸಂಪೂರ್ಣ ನಿಜವೆಂದು ಖಾತರಿ ನೀಡುವುದಿಲ್ಲ.",
      "ಸಂದೇಶವು ಹಣ, ಖಾತೆ ಅಥವಾ ವೈಯಕ್ತಿಕ ವಿವರಗಳಿಗೆ ಸಂಬಂಧಿಸಿದ್ದರೆ, ನಿಮ್ಮ ಕಾರ್ಡ್‌ನ ಹಿಂಭಾಗದ ಅಧಿಕೃತ ಸಂಖ್ಯೆ ಅಥವಾ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್ ಮೂಲಕ ಪರಿಶೀಲಿಸಿ.",
      "ಯಾರೊಂದಿಗೂ ಒಟಿಪಿ, ಯುಪಿಐ ಪಿನ್, ಸಿವಿವಿ ಅಥವಾ ಪಾಸ್‌ವರ್ಡ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ — ಅವರು ಬ್ಯಾಂಕ್ ಅಥವಾ ಪೊಲೀಸ್ ಎಂದು ಹೇಳಿಕೊಂಡರೂ ಸರಿ.",
    ],
  },
  suspicious: {
    en: [
      "Pause and do NOT click any link, scan any QR code, or call any number listed in this message.",
      "Check directly through the organisation's official app or customer care number (never from the message).",
      "If you did not lose money, report this suspicious communication through Chakshu on Sanchar Saathi (sancharsaathi.gov.in).",
      "Ask a trusted family member or use the chatbot below if you are unsure.",
    ],
    hi: [
      "रुकें और इस संदेश के किसी भी लिंक पर क्लिक न करें, क्यूआर कोड स्कैन न करें और न ही दिए गए नंबर पर कॉल करें।",
      "संस्था के आधिकारिक ऐप या कस्टमर केयर नंबर से खुद जांच करें (संदेश में लिखे नंबर से नहीं)।",
      "यदि पैसे का नुकसान नहीं हुआ है, तो इस संदिग्ध संदेश की रिपोर्ट संचार साथी (sancharsaathi.gov.in) पर 'चक्षु' के माध्यम से करें।",
      "शक हो तो परिवार के किसी भरोसेमंद सदस्य से पूछें या नीचे दिए चैटबॉट की मदद लें।",
    ],
    kn: [
      "ಸ್ವಲ್ಪ ನಿಲ್ಲಿರಿ; ಈ ಸಂದೇಶದಲ್ಲಿರುವ ಯಾವುದೇ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ಕ್ಯೂಆರ್ ಕೋಡ್ ಸ್ಕ್ಯಾನ್ ಮಾಡಬೇಡಿ ಮತ್ತು ನೀಡಿರುವ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಬೇಡಿ.",
      "ಸಂಸ್ಥೆಯ ಅಧಿಕೃತ ಆ್ಯಪ್ ಅಥವಾ ಗ್ರಾಹಕ ಸೇವಾ ಸಂಖ್ಯೆಯಿಂದ ನೇರವಾಗಿ ಪರಿಶೀಲಿಸಿ (ಸಂದೇಶದಲ್ಲಿರುವ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಬೇಡಿ).",
      "ಹಣ ಕಳೆದುಕೊಳ್ಳದಿದ್ದರೆ, ಈ ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶವನ್ನು ಸಂಚಾರ್ ಸಾಥಿ (sancharsaathi.gov.in) ನ 'ಚಕ್ಷು' ಪೋರ್ಟಲ್‌ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.",
      "ಸಂದೇಹವಿದ್ದರೆ ಕುಟುಂಬದ ನಂಬಿಕಸ್ಥರನ್ನು ಕೇಳಿ ಅಥವಾ ಕೆಳಗಿನ ಚಾಟ್‌ಬಾಟ್ ಸಹಾಯ ಪಡೆಯಿರಿ.",
    ],
  },
  high: {
    en: [
      "DO NOT click any link, reply, pay money, share OTP/PIN, or install any app mentioned in this message.",
      "If money was already lost or details were shared: call 1930 IMMEDIATELY, notify your bank to freeze/block cards or UPI, and file a complaint at cybercrime.gov.in — do not wait for a letter.",
      "Block and report the sender on SMS or WhatsApp, and keep this screenshot as evidence.",
      "If no money was lost, report the sender using Chakshu on Sanchar Saathi (sancharsaathi.gov.in).",
    ],
    hi: [
      "किसी भी लिंक पर क्लिक न करें, जवाब न दें, पैसे न भेजें, ओटीपी/पिन साझा न करें और कोई ऐप इंस्टॉल न करें।",
      "यदि पैसे कट गए हैं या जानकारी साझा हो गई है: तुरंत 1930 पर कॉल करें, अपने बैंक को कार्ड/यूपीआई ब्लॉक करने के लिए सूचित करें, और cybercrime.gov.in पर शिकायत दर्ज करें — पत्र का इंतजार न करें।",
      "संदेश भेजने वाले को SMS या व्हाट्सएप पर ब्लॉक और रिपोर्ट करें और इस स्क्रीनशॉट को सबूत के तौर पर सहेजकर रखें।",
      "यदि कोई नुकसान नहीं हुआ है, तो संचार साथी (sancharsaathi.gov.in) पर 'चक्षु' के माध्यम से रिपोर्ट करें।",
    ],
    kn: [
      "ಯಾವುದೇ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ, ಉತ್ತರ ನೀಡಬೇಡಿ, ಹಣ ಪಾವತಿಸಬೇಡಿ, ಒಟಿಪಿ/ಪಿನ್ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ ಮತ್ತು ಯಾವುದೇ ಆ್ಯಪ್ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ.",
      "ಈಗಾಗಲೇ ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದರೆ ಅಥವಾ ವಿವರ ಹಂಚಿಕೊಂಡಿದ್ದರೆ: ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ, ಕಾರ್ಡ್/ಯುಪಿಐ ಬ್ಲಾಕ್ ಮಾಡಲು ನಿಮ್ಮ ಬ್ಯಾಂಕ್‌ಗೆ ತಿಳಿಸಿ ಮತ್ತು cybercrime.gov.in ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ — ಪತ್ರಕ್ಕಾಗಿ ಕಾಯಬೇಡಿ.",
      "ಕಳುಹಿಸಿದವರನ್ನು SMS ಅಥವಾ ವಾಟ್ಸಾಪ್‌ನಲ್ಲಿ ಬ್ಲಾಕ್ ಮತ್ತು ವರದಿ ಮಾಡಿ, ಹಾಗೂ ಈ ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಅನ್ನು ಸಾಕ್ಷಿಯಾಗಿ ಇಟ್ಟುಕೊಳ್ಳಿ.",
      "ಹಣ ಕಳೆದುಕೊಳ್ಳದಿದ್ದರೆ, ಸಂಚಾರ್ ಸಾಥಿ (sancharsaathi.gov.in) ನ 'ಚಕ್ಷು' ನಲ್ಲಿ ವರದಿ ಮಾಡಿ.",
    ],
  },
};

const LINK_FLAG_COPY = {
  shortened_link: {
    weight: 18,
    severity: "medium",
    title: {
      en: "Shortened link hides the real website",
      hi: "छोटा (शॉर्ट) लिंक असली वेबसाइट छिपाता है",
      kn: "ಚಿಕ್ಕ (ಶಾರ್ಟ್) ಲಿಂಕ್ ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ ಮರೆಮಾಡುತ್ತದೆ",
    },
    detail: {
      en: "Shortened links (like bit.ly or tinyurl) are often used to mask phishing websites.",
      hi: "bit.ly या tinyurl जैसे छोटे लिंक का इस्तेमाल अक्सर नकली वेबसाइट छिपाने के लिए होता है।",
      kn: "bit.ly ಅಥವಾ tinyurl ನಂತಹ ಚಿಕ್ಕ ಲಿಂಕ್‌ಗಳನ್ನು ನಕಲಿ ವೆಬ್‌ಸೈಟ್‌ಗಳನ್ನು ಮರೆಮಾಡಲು ಬಳಸಲಾಗುತ್ತದೆ.",
    },
  },
  lookalike_brand: {
    weight: 38,
    severity: "high",
    title: {
      en: "Look-alike or spoofed bank/service link",
      hi: "नकली या मिलती-जुलती बैंक/सेवा वेबसाइट लिंक",
      kn: "ನಕಲಿ ಅಥವಾ ಬ್ಯಾಂಕ್/ಸೇವೆಯ ಹೆಸರನ್ನು ಹೋಲುವ ಲಿಂಕ್",
    },
    detail: {
      en: "This link uses a bank, government, or well-known brand name on an unofficial domain.",
      hi: "यह लिंक किसी बैंक, सरकारी सेवा या प्रसिद्ध ब्रांड के नाम का इस्तेमाल एक अनौपचारिक डोमेन पर कर रहा है।",
      kn: "ಈ ಲಿಂಕ್ ಬ್ಯಾಂಕ್, ಸರ್ಕಾರಿ ಸೇವೆ ಅಥವಾ ಪ್ರಸಿದ್ಧ ಬ್ರ್ಯಾಂಡ್ ಹೆಸರನ್ನು ಅನಧಿಕೃತ ಡೊಮೇನ್‌ನಲ್ಲಿ ಬಳಸುತ್ತಿದೆ.",
    },
  },
  suspicious_tld: {
    weight: 28,
    severity: "high",
    title: {
      en: "Link uses a high-risk domain ending",
      hi: "लिंक संदिग्ध डोमेन एक्सटेंशन का उपयोग करता है",
      kn: "ಲಿಂಕ್ ಅಪಾಯಕಾರಿ ಡೊಮೇನ್ ಅಂತ್ಯವನ್ನು ಬಳಸುತ್ತಿದೆ",
    },
    detail: {
      en: "Domain endings such as .xyz, .top, .click, .icu, or .vip are heavily abused for scam sites.",
      hi: ".xyz, .top, .click, .icu या .vip जैसे डोमेन का अक्सर ठगी वाली वेबसाइटों में उपयोग होता है।",
      kn: ".xyz, .top, .click, .icu ಅಥವಾ .vip ನಂತಹ ಡೊಮೇನ್‌ಗಳನ್ನು ವಂಚನೆ ವೆಬ್‌ಸೈಟ್‌ಗಳಲ್ಲಿ ಹೆಚ್ಚು ಬಳಸಲಾಗುತ್ತದೆ.",
    },
  },
  ip_url: {
    weight: 32,
    severity: "high",
    title: {
      en: "Link uses a raw IP address instead of a name",
      hi: "लिंक वेबसाइट नाम के बजाय सीधे IP नंबर का उपयोग करता है",
      kn: "ಲಿಂಕ್ ವೆಬ್‌ಸೈಟ್ ಹೆಸರಿನ ಬದಲಿಗೆ IP ಸಂಖ್ಯೆಯನ್ನು ಬಳಸುತ್ತಿದೆ",
    },
    detail: {
      en: "Legitimate banks and agencies never send links pointing to bare IP addresses.",
      hi: "असली बैंक और सरकारी विभाग कभी सीधे IP पते वाले लिंक नहीं भेजते।",
      kn: "ನಿಜವಾದ ಬ್ಯಾಂಕ್ ಮತ್ತು ಸರ್ಕಾರಿ ಸಂಸ್ಥೆಗಳು ಎಂದಿಗೂ IP ಸಂಖ್ಯೆಯ ಲಿಂಕ್ ಕಳುಹಿಸುವುದಿಲ್ಲ.",
    },
  },
  apk_download: {
    weight: 42,
    severity: "high",
    title: {
      en: "Link points to an Android APK file download",
      hi: "लिंक सीधे Android APK ऐप डाउनलोड करता है",
      kn: "ಲಿಂಕ್ ನೇರವಾಗಿ Android APK ಫೈಲ್ ಡೌನ್‌ಲೋಡ್ ಮಾಡುತ್ತದೆ",
    },
    detail: {
      en: "Never install APK files sent over SMS or WhatsApp; they commonly steal OTPs and banking access.",
      hi: "SMS या व्हाट्सएप पर भेजी गई APK फाइल कभी इंस्टॉल न करें; इससे ओटीपी और बैंक एक्सेस चोरी हो सकता है।",
      kn: "SMS ಅಥವಾ ವಾಟ್ಸಾಪ್‌ನಲ್ಲಿ ಬರುವ APK ಫೈಲ್‌ಗಳನ್ನು ಎಂದಿಗೂ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ; ಅವು ಒಟಿಪಿ ಮತ್ತು ಬ್ಯಾಂಕ್ ವಿವರ ಕದಿಯಬಹುದು.",
    },
  },
  punycode: {
    weight: 32,
    severity: "high",
    title: {
      en: "Link uses disguised international characters (punycode)",
      hi: "लिंक में छिपे हुए अलग भाषा के अक्षर (punycode) हैं",
      kn: "ಲಿಂಕ್‌ನಲ್ಲಿ ವೇಷಮರೆಸಿದ ಅಂತರರಾಷ್ಟ್ರೀಯ ಅಕ್ಷರಗಳಿವೆ (punycode)",
    },
    detail: {
      en: "Attackers substitute visually similar characters to fake trusted websites.",
      hi: "ठग असली वेबसाइट जैसा दिखने के लिए मिलते-जुलते अक्षरों की नकल करते हैं।",
      kn: "ನಂಬಿಕಸ್ಥ ವೆಬ್‌ಸೈಟ್‌ನಂತೆ ಕಾಣಿಸಲು ವಂಚಕರು ಒಂದೇ ರೀತಿ ಕಾಣುವ ಅಕ್ಷರಗಳನ್ನು ಬಳಸುತ್ತಾರೆ.",
    },
  },
  at_trick: {
    weight: 30,
    severity: "high",
    title: {
      en: "Link uses '@' symbol to hide its real destination",
      hi: "लिंक असली पता छिपाने के लिए '@' चिन्ह का उपयोग करता है",
      kn: "ಲಿಂಕ್ ನಿಜವಾದ ವಿಳಾಸ ಮರೆಮಾಡಲು '@' ಚಿಹ್ನೆಯನ್ನು ಬಳಸುತ್ತದೆ",
    },
    detail: {
      en: "Text before '@' in a web link is ignored by browsers; the real destination comes after '@'.",
      hi: "वेब लिंक में '@' के पहले लिखा नाम भ्रमित करने के लिए होता है; असली वेबसाइट '@' के बाद होती है।",
      kn: "ವೆಬ್ ಲಿಂಕ್‌ನಲ್ಲಿ '@' ಹಿಂದಿನ ಭಾಗವನ್ನು ಬ್ರೌಸರ್ ನಿರ್ಲಕ್ಷಿಸುತ್ತದೆ; ನಿಜವಾದ ವೆಬ್‌ಸೈಟ್ '@' ನಂತರ ಇರುತ್ತದೆ.",
    },
  },
  phishing_keywords_domain: {
    weight: 26,
    severity: "high",
    title: {
      en: "Link name mixes hyphens with urgent account words",
      hi: "लिंक में कई डैश (-) के साथ खाता या वेरिफाई शब्द हैं",
      kn: "ಲಿಂಕ್‌ನಲ್ಲಿ ಹಲವು ಹೈಫನ್ (-) ಗಳೊಂದಿಗೆ ಖಾತೆ/ಪರಿಶೀಲನೆ ಪದಗಳಿವೆ",
    },
    detail: {
      en: "Hyphenated domains containing words like 'verify', 'kyc', or 'update' frequently impersonate official portals.",
      hi: "'verify', 'kyc' या 'update' जैसे शब्दों वाले हाइफन डोमेन अक्सर नकली पोर्टल होते हैं।",
      kn: "'verify', 'kyc' ಅಥವಾ 'update' ಪದಗಳಿರುವ ಹೈಫನ್ ಡೊಮೇನ್‌ಗಳು ಸಾಮಾನ್ಯವಾಗಿ ನಕಲಿ ಪೋರ್ಟಲ್‌ಗಳಾಗಿರುತ್ತವೆ.",
    },
  },
  insecure_http: {
    weight: 12,
    severity: "medium",
    title: {
      en: "Unencrypted HTTP link for sensitive action",
      hi: "संवेदनशील काम के लिए असुरक्षित HTTP लिंक",
      kn: "ಸೂಕ್ಷ್ಮ ಕ್ರಿಯೆಗಾಗಿ ಅಸುರಕ್ಷಿತ HTTP ಲಿಂಕ್",
    },
    detail: {
      en: "Official banking and KYC portals always use HTTPS, never plain HTTP.",
      hi: "असली बैंक और केवाईसी पोर्टल हमेशा HTTPS का उपयोग करते हैं, साधारण HTTP नहीं।",
      kn: "ನಿಜವಾದ ಬ್ಯಾಂಕ್ ಮತ್ತು ಕೆವೈಸಿ ಪೋರ್ಟಲ್‌ಗಳು ಯಾವಾಗಲೂ HTTPS ಬಳಸುತ್ತವೆ, HTTP ಅಲ್ಲ.",
    },
  },
};

export function analyzeWithRules({
  text = "",
  sender = "",
  links = [],
  lang = "en",
} = {}) {
  const safeLang = ["en", "hi", "kn"].includes(lang) ? lang : "en";
  const body = String(text || "").trim();
  const detectedSender = String(sender || "").trim() || extractSender(body);
  const allLinks = [
    ...new Set([
      ...(Array.isArray(links) ? links.filter(Boolean) : []),
      ...extractLinks(body),
    ]),
  ];
  const inspectedLinks = inspectLinks(allLinks);

  const isDefensiveOtp = DEFENSIVE_OTP_RE.test(body);
  const isGenuineTxn = GENUINE_TRANSACTION_RE.test(body);
  const hasSuspiciousLink = inspectedLinks.some((l) => l.suspicious);

  const ruleFlags = [];
  const scamTypeSet = new Set();
  const consequenceSet = new Set();
  let score = 0;
  let highSignals = 0;

  for (const rule of RULES) {
    if (
      rule.skipIfDefensiveOtp &&
      isDefensiveOtp &&
      !hasSuspiciousLink
    ) {
      continue;
    }

    let matchedEvidence = "";
    for (const pat of rule.patterns) {
      const m = body.match(pat);
      if (m) {
        matchedEvidence = m[0].trim().slice(0, 90);
        break;
      }
    }

    if (matchedEvidence) {
      ruleFlags.push({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        weight: rule.weight,
        title: rule.title,
        detail: rule.detail,
        evidence: matchedEvidence,
      });
      scamTypeSet.add(rule.category);
      rule.consequences.forEach((c) => consequenceSet.add(c));
      if (rule.severity === "high") highSignals++;
    }
  }

  // Link flags (deduplicated by flag type so 3 similar links don't overflow awkwardly, though still raising score)
  const seenLinkFlags = new Set();
  for (const linkInfo of inspectedLinks) {
    if (linkInfo.suspicious) {
      scamTypeSet.add("phishing_link");
      consequenceSet.add("money_loss");
      consequenceSet.add("account_takeover");
      if (linkInfo.reasons.includes("apk_download")) {
        consequenceSet.add("malware");
      }
      if (linkInfo.reasons.includes("lookalike_brand")) {
        scamTypeSet.add("impersonation");
        consequenceSet.add("identity_misuse");
      }
    }
    for (const reasonId of linkInfo.reasons) {
      if (seenLinkFlags.has(reasonId)) continue;
      seenLinkFlags.add(reasonId);
      const copy = LINK_FLAG_COPY[reasonId];
      if (!copy) continue;
      ruleFlags.push({
        id: `link_${reasonId}`,
        category: reasonId === "apk_download" ? "malware" : "phishing_link",
        severity: copy.severity,
        weight: copy.weight,
        title: copy.title,
        detail: copy.detail,
        evidence: linkInfo.defanged,
      });
      if (copy.severity === "high") highSignals++;
    }
  }

  // Personal mobile number impersonating a bank, utility, or authority
  const isPersonalMobile = /^(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}$/.test(
    detectedSender.trim()
  );
  if (
    isPersonalMobile &&
    (scamTypeSet.has("fake_kyc") ||
      scamTypeSet.has("digital_arrest") ||
      scamTypeSet.has("lottery") ||
      scamTypeSet.has("impersonation") ||
      scamTypeSet.has("job") ||
      scamTypeSet.has("loan"))
  ) {
    ruleFlags.push({
      id: "unofficial_personal_sender",
      category: "impersonation",
      severity: "high",
      weight: 20,
      title: {
        en: "Sent from a personal mobile number",
        hi: "निजी मोबाइल नंबर से भेजा गया संदेश",
        kn: "ವೈಯಕ್ತಿಕ ಮೊಬೈಲ್ ಸಂಖ್ಯೆಯಿಂದ ಕಳುಹಿಸಿದ ಸಂದೇಶ",
      },
      detail: {
        en: "Banks, utilities, and government offices use official sender IDs (like XX-SBIBNK), not regular mobile numbers.",
        hi: "बैंक, बिजली विभाग और सरकारी दफ्तर आधिकारिक सेंडर आईडी का उपयोग करते हैं, साधारण मोबाइल नंबर का नहीं।",
        kn: "ಬ್ಯಾಂಕ್, ವಿದ್ಯುತ್ ಇಲಾಖೆ ಮತ್ತು ಸರ್ಕಾರಿ ಕಚೇರಿಗಳು ಅಧಿಕೃತ ಸೆಂಡರ್ ಐಡಿ ಬಳಸುತ್ತವೆ, ಸಾಮಾನ್ಯ ಮೊಬೈಲ್ ಸಂಖ್ಯೆಯನ್ನಲ್ಲ.",
      },
      evidence: detectedSender,
    });
    highSignals++;
  }

  // "Call this number" paired with urgency/KYC/electricity/lottery
  const hasCallPhone =
    /\b(call|contact|whatsapp|reach|dial|संपर्क|कॉल|ಫೋನ್|ಕರೆ)\b.{0,40}(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}/i.test(
      body
    );
  if (
    hasCallPhone &&
    (scamTypeSet.has("fake_kyc") ||
      scamTypeSet.has("urgency") ||
      scamTypeSet.has("lottery") ||
      scamTypeSet.has("job") ||
      scamTypeSet.has("loan") ||
      scamTypeSet.has("digital_arrest"))
  ) {
    ruleFlags.push({
      id: "call_private_number",
      category: "impersonation",
      severity: "medium",
      weight: 18,
      title: {
        en: "Urges calling or messaging a private mobile number",
        hi: "निजी मोबाइल नंबर पर कॉल या व्हाट्सएप करने को कहा गया",
        kn: "ವೈಯಕ್ತಿಕ ಮೊಬೈಲ್ ಸಂಖ್ಯೆಗೆ ಕರೆ ಅಥವಾ ವಾಟ್ಸಾಪ್ ಮಾಡಲು ಒತ್ತಾಯ",
      },
      detail: {
        en: "Never call phone numbers written inside suspicious alerts; look up the official helpline separately.",
        hi: "संदिग्ध संदेश में लिखे नंबर पर कभी कॉल न करें; हमेशा आधिकारिक हेल्पलाइन अलग से खोजें।",
        kn: "ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶದಲ್ಲಿನ ಸಂಖ್ಯೆಗೆ ಎಂದಿಗೂ ಕರೆ ಮಾಡಬೇಡಿ; ಅಧಿಕೃತ ಸಹಾಯವಾಣಿಯನ್ನು ಪ್ರತ್ಯೇಕವಾಗಿ ಹುಡುಕಿ.",
      },
      evidence: (body.match(/(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}/) || [""])[0],
    });
  }

  // Combine weights with diminishing returns while guaranteeing strong scams hit High (>=70)
  const sortedWeights = ruleFlags
    .map((f) => f.weight)
    .sort((a, b) => b - a);
  if (sortedWeights.length > 0) {
    score = sortedWeights[0];
    for (let i = 1; i < sortedWeights.length; i++) {
      score += Math.round(sortedWeights[i] * (i === 1 ? 0.72 : i === 2 ? 0.55 : 0.4));
    }
  }

  // Minimum floors for unmistakably dangerous signals so PRD recall stays super strong
  if (ruleFlags.some((f) => f.id === "digital_arrest")) {
    score = Math.max(score, 84);
  }
  if (ruleFlags.some((f) => f.id === "link_apk_download")) {
    score = Math.max(score, 82);
  }
  if (ruleFlags.some((f) => f.id === "link_lookalike_brand") && (scamTypeSet.has("urgency") || scamTypeSet.has("fake_kyc") || scamTypeSet.has("lottery") || scamTypeSet.has("otp_theft"))) {
    score = Math.max(score, 82);
  }
  if (ruleFlags.some((f) => f.id === "otp_theft") && !isDefensiveOtp) {
    score = Math.max(score, 74);
  }
  if (ruleFlags.some((f) => f.id === "remote_access_malware")) {
    score = Math.max(score, 78);
  }
  if (ruleFlags.some((f) => f.id === "prompt_injection_attempt")) {
    score = Math.max(score, 68);
  }
  if (
    highSignals >= 2 &&
    score < 72
  ) {
    score = 72;
  }

  // Gentle false-positive dampening for clearly genuine bank alerts/OTPs with zero suspicious links/requests
  if (
    (isDefensiveOtp || isGenuineTxn) &&
    !hasSuspiciousLink &&
    !ruleFlags.some((f) =>
      ["digital_arrest", "fake_kyc", "otp_theft", "remote_access_malware", "lottery_prize", "job_task_scam", "prompt_injection_attempt"].includes(f.id)
    )
  ) {
    score = Math.min(score, 22);
  }

  score = Math.max(0, Math.min(100, Math.round(score)));
  const riskLevel = getRiskLevel(score);

  const reasons = ruleFlags.map((f) =>
    `${f.title[safeLang] || f.title.en}: ${f.detail[safeLang] || f.detail.en}`
  );
  const consequenceText = [...consequenceSet].map(
    (c) => (CONSEQUENCE_LABELS[c] && CONSEQUENCE_LABELS[c][safeLang]) || CONSEQUENCE_LABELS[c]?.en || c
  );
  const advice = ADVICE_BY_LEVEL[riskLevel][safeLang] || ADVICE_BY_LEVEL[riskLevel].en;

  // Low-risk explicit message when zero flags matched
  if (reasons.length === 0) {
    reasons.push(
      safeLang === "hi"
        ? "निश्चित नियम जांच में कोई स्पष्ट ठगी पैटर्न, नकली लिंक या ओटीपी मांग नहीं मिली।"
        : safeLang === "kn"
        ? "ನಿಯಮ ಆಧಾರಿತ ಪರೀಕ್ಷೆಯಲ್ಲಿ ಯಾವುದೇ ಸ್ಪಷ್ಟ ವಂಚನೆ ವಿನ್ಯಾಸ, ನಕಲಿ ಲಿಂಕ್ ಅಥವಾ ಒಟಿಪಿ ಬೇಡಿಕೆ ಕಂಡುಬಂದಿಲ್ಲ."
        : "No clear scam patterns, look-alike links, or OTP/PIN requests were found by the rule check."
    );
  }

  return {
    score,
    riskLevel,
    scamTypes: [...scamTypeSet],
    ruleFlags,
    extractedLinks: inspectedLinks,
    extractedSender: detectedSender,
    consequences: [...consequenceSet],
    reasons,
    consequenceText,
    advice,
  };
}

// Guardrail for chatbot input: detect if user accidentally types secrets before sending!
export function containsSensitiveData(text = "") {
  const s = String(text || "");
  const cardMatch = s.match(/(?:\b\d{4}[\s-]?){3}\d{4}\b/);
  const otpShareMatch =
    /\b(?:otp|pin|mpin|cvv|passcode|password|ओटीपी|पिन|ಒಟಿಪಿ|ಪಿನ್)\b\s*(?:is|was|hai|=|:|-|है|ಆಗಿದೆ)?\s*\d{3,8}\b/i.test(
      s
    );
  const cvvMatch = /\bcvv\s*(?:is|:|=|-)?\s*\d{3,4}\b/i.test(s);
  const detected = [];
  if (cardMatch) detected.push("card_number");
  if (otpShareMatch) detected.push("otp_pin");
  if (cvvMatch && !detected.includes("otp_pin")) detected.push("cvv");
  return detected;
}
