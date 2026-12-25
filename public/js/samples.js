// Generates crisp synthetic SMS/WhatsApp screenshot PNGs on Canvas for quick demo & testing
// in English, Hindi, and Kannada — works offline and respects strict CSP.

const SAMPLES = {
  kyc_scam: {
    en: {
      sender: "+91 98450 11223",
      app: "Messages (SMS)",
      time: "10:14 AM",
      body: "URGENT: Dear customer, your SBI YONO account & PAN KYC will be blocked today within 2 hours. Update KYC immediately or your account will be suspended. Click http://sb1-kyc-update.xyz/verify or call officer 9845011223.",
    },
    hi: {
      sender: "+91 98110 22334",
      app: "संदेश (SMS)",
      time: "10:14 AM",
      body: "तुरंत ध्यान दें: प्रिय ग्राहक, आपका बैंक खाता और पैन केवाईसी आज 2 घंटे में ब्लॉक हो जाएगा। खाता चालू रखने के लिए अभी अपना केवाईसी अपडेट करें और ओटीपी बताएं: http://sbi-kyc-verify.xyz/pan",
    },
    kn: {
      sender: "+91 99001 33445",
      app: "ಸಂದೇಶಗಳು (SMS)",
      time: "10:14 AM",
      body: "ತುರ್ತು ಸೂಚನೆ: ಆತ್ಮೀಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ ಮತ್ತು ಪ್ಯಾನ್ ಕೆವೈಸಿ ಇಂದು 2 ಗಂಟೆಯಲ್ಲಿ ಬ್ಲಾಕ್ ಆಗುತ್ತದೆ. ತಕ್ಷಣ ಅಪ್‌ಡೇಟ್ ಮಾಡಿ ಮತ್ತು ಒಟಿಪಿ ಕಳುಹಿಸಿ: http://sbi-kyc-update.xyz/verify",
    },
  },
  digital_arrest: {
    en: {
      sender: "+91 97123 44556",
      app: "WhatsApp",
      time: "11:42 AM",
      body: "CBI & Mumbai Customs Notice: A FedEx parcel in your Aadhaar name containing illegal drugs was seized. You are under Digital Arrest. Stay on video call on Skype immediately and DO NOT tell anyone or family. Arrest warrant issued.",
    },
    hi: {
      sender: "+91 97123 44556",
      app: "व्हाट्सएप",
      time: "11:42 AM",
      body: "सीबीआई और कस्टम नोटिस: आपके आधार पर भेजे गए पार्सल में ड्रग्स पकड़े गए हैं। आप डिजिटल अरेस्ट में हैं। तुरंत वीडियो कॉल पर बने रहें और किसी को मत बताना। गिरफ्तारी वारंट जारी हुआ है।",
    },
    kn: {
      sender: "+91 97123 44556",
      app: "ವಾಟ್ಸಾಪ್",
      time: "11:42 AM",
      body: "ಸಿಬಿಐ ಮತ್ತು ಕಸ್ಟಮ್ಸ್ ನೋಟಿಸ್: ನಿಮ್ಮ ಆಧಾರ್ ಹೆಸರಿನ ಪಾರ್ಸೆಲ್‌ನಲ್ಲಿ ಮಾದಕ ದ್ರವ್ಯ ಸಿಕ್ಕಿದೆ. ನೀವು ಡಿಜಿಟಲ್ ಅರೆಸ್ಟ್‌ನಲ್ಲಿದ್ದೀರಿ. ತಕ್ಷಣ ವಿಡಿಯೋ ಕರೆಯಲ್ಲಿ ಇರಿ ಮತ್ತು ಯಾರಿಗೂ ಹೇಳಬೇಡಿ. ಬಂಧನ ವಾರಂಟ್ ಜಾರಿಯಾಗಿದೆ.",
    },
  },
  genuine_otp: {
    en: {
      sender: "AD-HDFCBK",
      app: "Messages (SMS)",
      time: "09:05 AM",
      body: "482913 is your One Time Password (OTP) for online login to HDFC Bank NetBanking. Valid for 5 mins. Do NOT share this OTP with anyone. Bank never asks for your OTP.",
    },
    hi: {
      sender: "AD-HDFCBK",
      app: "संदेश (SMS)",
      time: "09:05 AM",
      body: "482913 आपका HDFC बैंक लॉगिन ओटीपी है। यह 5 मिनट के लिए मान्य है। कृपया इस ओटीपी को किसी के साथ साझा न करें। बैंक कभी ओटीपी नहीं मांगता।",
    },
    kn: {
      sender: "AD-HDFCBK",
      app: "ಸಂದೇಶಗಳು (SMS)",
      time: "09:05 AM",
      body: "482913 ನಿಮ್ಮ HDFC ಬ್ಯಾಂಕ್ ಲಾಗಿನ್ ಒಟಿಪಿ ಆಗಿದೆ. ಇದು 5 ನಿಮಿಷ ಮಾನ್ಯವಾಗಿರುತ್ತದೆ. ದಯವಿಟ್ಟು ಇದನ್ನು ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ. ಬ್ಯಾಂಕ್ ಎಂದಿಗೂ ಒಟಿಪಿ ಕೇಳುವುದಿಲ್ಲ.",
    },
  },
};

export async function createSampleScreenshot(kind = "kyc_scam", lang = "en") {
  const sample = SAMPLES[kind]?.[lang] || SAMPLES.kyc_scam.en;

  if (document.fonts?.ready) {
    try {
      await document.fonts.ready;
    } catch {
      // ignore
    }
  }

  const canvas = document.createElement("canvas");
  canvas.width = 680;
  canvas.height = 420;
  const ctx = canvas.getContext("2d");

  // Phone frame backdrop
  ctx.fillStyle = "#e2e8f0";
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  // Header bar
  ctx.fillStyle = kind === "digital_arrest" ? "#075e54" : "#1e293b";
  ctx.fillRect(0, 0, canvas.width, 82);

  ctx.fillStyle = "#ffffff";
  ctx.font = '700 22px "Noto Sans", "Noto Sans Devanagari", "Noto Sans Kannada", sans-serif';
  ctx.textBaseline = "top";
  ctx.fillText(sample.sender, 28, 18);

  ctx.fillStyle = "#cbd5e1";
  ctx.font = '400 15px "Noto Sans", "Noto Sans Devanagari", "Noto Sans Kannada", sans-serif';
  ctx.fillText(sample.app, 28, 50);

  // Message bubble
  const bx = 28;
  const by = 114;
  const bw = 600;
  const bh = 266;
  ctx.fillStyle = "#ffffff";
  ctx.strokeStyle = "#cbd5e1";
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.roundRect(bx, by, bw, bh, 18);
  ctx.fill();
  ctx.stroke();

  // Wrap body text
  ctx.fillStyle = "#0f172a";
  ctx.font = '400 21px "Noto Sans", "Noto Sans Devanagari", "Noto Sans Kannada", sans-serif';
  const words = sample.body.split(/\s+/);
  const lines = [];
  let line = "";
  for (const w of words) {
    const test = line ? `${line} ${w}` : w;
    if (ctx.measureText(test).width <= bw - 56) {
      line = test;
    } else {
      lines.push(line);
      line = w;
    }
  }
  if (line) lines.push(line);

  let ty = by + 26;
  for (const l of lines.slice(0, 7)) {
    ctx.fillText(l, bx + 26, ty);
    ty += 31;
  }

  ctx.fillStyle = "#64748b";
  ctx.font = '400 14px "Noto Sans", sans-serif';
  ctx.fillText(sample.time, bx + bw - 92, by + bh - 30);

  const dataUrl = canvas.toDataURL("image/png");
  const base64 = dataUrl.split(",")[1];

  return {
    dataUrl,
    base64,
    mimeType: "image/png",
    name: `sample-${kind}-${lang}.png`,
    text: `${sample.sender}: ${sample.body}`,
    sender: sample.sender,
  };
}
