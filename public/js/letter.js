// Formal cyber crime complaint letter generator in English, Hindi, and Kannada.
// Addressed to the local Cyber Crime Police Station and lists screenshot + analysis report as attachments.

function fmtDate(isoOrLocal) {
  if (!isoOrLocal) return new Date().toLocaleString("en-IN");
  const d = new Date(isoOrLocal);
  if (Number.isNaN(d.getTime())) return String(isoOrLocal);
  return d.toLocaleString("en-IN", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function buildComplaintLetter({
  lang = "en",
  lossStatus = "no",
  name = "",
  phone = "",
  address = "",
  station = "",
  dateTime = "",
  sender = "",
  amount = "",
  txnId = "",
  description = "",
  analysis = null,
  reportId = "",
  extractedText = "",
}) {
  const today = new Date().toLocaleDateString("en-IN", {
    year: "numeric",
    month: "long",
    day: "numeric",
  });
  const incidentWhen = fmtDate(dateTime);
  const safeName = name.trim() || "[Your Full Name]";
  const safePhone = phone.trim() || "[Your Contact Number]";
  const safeAddress = address.trim() || "[Your Full Address]";
  const safeStation = station.trim() || "[City / District]";
  const safeSender = sender.trim() || analysis?.extractedSender || "[Unknown Sender / Number / ID]";
  const safeDesc = description.trim() || "[Brief description of the suspicious message / incident]";
  const score = analysis ? `${analysis.score}/100` : "N/A";
  const modeNote =
    analysis?.mode === "ai" ? "AI Vision + Fixed Rules" : "Basic Check (Fixed Rules)";
  const linksList = (analysis?.extractedLinks || [])
    .map((l) => (typeof l === "string" ? l : l.defanged || l.url))
    .filter(Boolean)
    .join(", ");
  const msgSnippet = (extractedText || analysis?.extractedText || "").trim().slice(0, 600);
  const hasLoss = lossStatus === "yes";

  if (lang === "hi") {
    return `तारीख: ${today}

सेवा में,
थाना प्रभारी,
साइबर क्राइम पुलिस स्टेशन,
${safeStation}

विषय: ${hasLoss ? "ऑनलाइन साइबर ठगी / आर्थिक नुकसान की शिकायत" : "संदिग्ध धोखाधड़ी संदेश / ठगी के प्रयास की शिकायत"}

महोदय / महोदया,

मैं, ${safeName}, निवासी ${safeAddress}, मोबाइल नंबर ${safePhone}, आपके संज्ञान में एक ${hasLoss ? "ऑनलाइन ठगी की घटना" : "संदिग्ध ठगी के प्रयास"} की शिकायत दर्ज कराना चाहता/चाहती हूँ।

घटना का विवरण:
1. घटना की तारीख एवं समय: ${incidentWhen}
2. संदिग्ध भेजने वाले का नंबर / आईडी: ${safeSender}
3. संदिग्ध लिंक (यदि कोई हो, क्लिक न करें): ${linksList || "कोई लिंक नहीं"}
4. ${hasLoss ? `खोई हुई राशि: ₹ ${amount.trim() || "[राशि लिखें]"}` : "आर्थिक नुकसान: कोई पैसा नहीं कटा (केवल संदिग्ध प्रयास)"}
${hasLoss ? `5. ट्रांजैक्शन आईडी / UTR नंबर: ${txnId.trim() || "[UTR / Transaction ID लिखें]"}\n` : ""}6. संक्षिप्त विवरण:
${safeDesc}

संदिग्ध संदेश का अंश (सुरक्षित रिकॉर्ड हेतु):
"${msgSnippet || "[स्क्रीनशॉट संलग्न]"}"

प्रारंभिक विश्लेषण संदर्भ:
SAFE CLICK-AI रिपोर्ट आईडी: ${reportId || "N/A"} | जोखिम स्कोर: ${score} (${modeNote})

अतः आपसे विनम्र अनुरोध है कि उपरोक्त नंबर/स्रोत एवं घटना की उचित जांच कर दोषियों के विरुद्ध आवश्यक कानूनी कार्रवाई करने की कृपा करें। ${hasLoss ? "मैं अपने बैंक और हेल्पलाइन 1930 / cybercrime.gov.in पर भी सूचना दे रहा/रही हूँ।" : "मैं इस संदिग्ध संदेश को संचार साथी (चक्षु) पर भी रिपोर्ट कर रहा/रही हूँ।"}

धन्यवाद।

भवदीय,
${safeName}
संपर्क नंबर: ${safePhone}
पता: ${safeAddress}

संलग्नक (Attachments):
1. संदिग्ध संदेश / कॉल का स्क्रीनशॉट
2. SAFE CLICK-AI विश्लेषण रिपोर्ट (PDF)${hasLoss ? "\n3. बैंक स्टेटमेंट / ट्रांजैक्शन रसीद की प्रति" : ""}`;
  }

  if (lang === "kn") {
    return `ದಿನಾಂಕ: ${today}

ಇವರಿಗೆ,
ಠಾಣಾಧಿಕಾರಿಗಳು,
ಸೈಬರ್ ಕ್ರೈಮ್ ಪೊಲೀಸ್ ಠಾಣೆ,
${safeStation}

ವಿಷಯ: ${hasLoss ? "ಆನ್‌ಲೈನ್ ಸೈಬರ್ ವಂಚನೆ ಮತ್ತು ಹಣ ನಷ್ಟದ ಕುರಿತು ದೂರು" : "ಅನುಮಾನಾಸ್ಪದ ವಂಚನೆ ಸಂದೇಶ / ವಂಚನೆ ಪ್ರಯತ್ನದ ಕುರಿತು ದೂರು"}

ಮಾನ್ಯರೇ,

ನಾನು, ${safeName}, ವಿಳಾಸ: ${safeAddress}, ಮೊಬೈಲ್ ಸಂಖ್ಯೆ: ${safePhone}, ನಿಮ್ಮ ಗಮನಕ್ಕೆ ಈ ಕೆಳಗಿನ ${hasLoss ? "ಆನ್‌ಲೈನ್ ವಂಚನೆ ಘಟನೆ" : "ಅನುಮಾನಾಸ್ಪದ ವಂಚನೆ ಪ್ರಯತ್ನ"} ಯನ್ನು ತರುತ್ತಿದ್ದೇನೆ.

ಘಟನೆಯ ವಿವರಗಳು:
1. ಘಟನೆಯ ದಿನಾಂಕ ಮತ್ತು ಸಮಯ: ${incidentWhen}
2. ಅನುಮಾನಾಸ್ಪದ ಕಳುಹಿಸಿದವರ ಸಂಖ್ಯೆ / ಐಡಿ: ${safeSender}
3. ಅನುಮಾನಾಸ್ಪದ ಲಿಂಕ್‌ಗಳು (ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ): ${linksList || "ಯಾವುದೇ ಲಿಂಕ್ ಇಲ್ಲ"}
4. ${hasLoss ? `ಕಳೆದುಕೊಂಡ ಮೊತ್ತ: ₹ ${amount.trim() || "[ಮೊತ್ತ ಬರೆಯಿರಿ]"}` : "ಆರ್ಥಿಕ ನಷ್ಟ: ಹಣ ಕಳೆದುಕೊಂಡಿಲ್ಲ (ವಂಚನೆಯ ಪ್ರಯತ್ನ ಮಾತ್ರ)"}
${hasLoss ? `5. ಟ್ರಾನ್ಸಾಕ್ಷನ್ ಐಡಿ / UTR ಸಂಖ್ಯೆ: ${txnId.trim() || "[UTR / Transaction ID ಬರೆಯಿರಿ]"}\n` : ""}6. ಸಂಕ್ಷಿಪ್ತ ವಿವರಣೆ:
${safeDesc}

ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶದ ಪಠ್ಯ (ಸಾಕ್ಷಿಗಾಗಿ):
"${msgSnippet || "[ಸ್ಕ್ರೀನ್‌ಶಾಟ್ ಲಗತ್ತಿಸಲಾಗಿದೆ]"}"

ಪ್ರಾಥಮಿಕ ವಿಶ್ಲೇಷಣಾ ಉಲ್ಲೇಖ:
SAFE CLICK-AI ವರದಿ ಐಡಿ: ${reportId || "N/A"} | ಅಪಾಯದ ಸ್ಕೋರ್: ${score} (${modeNote})

ಆದ್ದರಿಂದ, ದಯವಿಟ್ಟು ಈ ಸಂಖ್ಯೆ/ಮೂಲದ ವಿರುದ್ಧ ತನಿಖೆ ನಡೆಸಿ ಸೂಕ್ತ ಕಾನೂನು ಕ್ರಮ ಕೈಗೊಳ್ಳಬೇಕೆಂದು ವಿನಂತಿಸುತ್ತೇನೆ. ${hasLoss ? "ನಾನು ಈಗಾಗಲೇ 1930 ಸಹಾಯವಾಣಿ / cybercrime.gov.in ಮತ್ತು ನನ್ನ ಬ್ಯಾಂಕ್‌ಗೆ ಮಾಹಿತಿ ನೀಡುತ್ತಿದ್ದೇನೆ." : "ನಾನು ಈ ಸಂದೇಶವನ್ನು ಸಂಚಾರ್ ಸಾಥಿ (ಚಕ್ಷು) ನಲ್ಲಿಯೂ ವರದಿ ಮಾಡುತ್ತಿದ್ದೇನೆ."}

ಧನ್ಯವಾದಗಳು.

ಇಂತಿ ವಿಶ್ವಾಸಿ,
${safeName}
ಸಂಪರ್ಕ ಸಂಖ್ಯೆ: ${safePhone}
ವಿಳಾಸ: ${safeAddress}

ಲಗತ್ತುಗಳು (Attachments):
1. ಅನುಮಾನಾಸ್ಪದ ಸಂದೇಶದ ಸ್ಕ್ರೀನ್‌ಶಾಟ್
2. SAFE CLICK-AI ವಿಶ್ಲೇಷಣಾ ವರದಿ (PDF)${hasLoss ? "\n3. ಬ್ಯಾಂಕ್ ಸ್ಟೇಟ್‌ಮೆಂಟ್ / ವಹಿವಾಟು ರಸೀದಿ ಪ್ರತಿ" : ""}`;
  }

  return `Date: ${today}

To,
The Station House Officer,
Cyber Crime Police Station,
${safeStation}

Subject: ${hasLoss ? "Formal Complaint Regarding Online Financial Fraud / Cyber Scam" : "Complaint Regarding Suspicious Scam Message / Fraud Attempt"}

Respected Sir / Madam,

I, ${safeName}, residing at ${safeAddress} (Contact: ${safePhone}), wish to report a ${hasLoss ? "cyber fraud incident involving financial loss / data compromise" : "suspicious scam attempt"} for your kind investigation and necessary action.

Incident Details:
1. Date & Time of Incident: ${incidentWhen}
2. Sender's Number / ID / Handle: ${safeSender}
3. Links Found (defanged, do not click): ${linksList || "None detected"}
4. ${hasLoss ? `Amount Lost: Rs. ${amount.trim() || "[Enter amount]"}` : "Financial Loss: None (suspicious attempt only)"}
${hasLoss ? `5. Transaction ID / UTR Number: ${txnId.trim() || "[Enter UTR / Transaction ID]"}\n` : ""}6. Short Description of Incident:
${safeDesc}

Extracted Message Content (for record):
"${msgSnippet || "[See attached screenshot]"}"

Preliminary Analysis Reference:
SAFE CLICK-AI Report ID: ${reportId || "N/A"} | Risk Score: ${score} (${modeNote})

I kindly request you to register this complaint, investigate the sender/source, and take appropriate legal action. ${hasLoss ? "I am also calling 1930, informing my bank, and filing on cybercrime.gov.in immediately." : "I am also reporting this suspicious communication through Chakshu on sancharsaathi.gov.in."}

Thank you.

Yours faithfully,
${safeName}
Contact Number: ${safePhone}
Address: ${safeAddress}

Attachments:
1. Screenshot of the suspicious SMS / WhatsApp message / link
2. SAFE CLICK-AI Analysis Report (PDF)${hasLoss ? "\n3. Copy of bank statement / UPI transaction receipt" : ""}`;
}
