// Main SAFE CLICK-AI client controller.
// Wires language switch, privacy consent, drag-and-drop/camera/gallery upload,
// text review & re-analysis, Chart.js risk gauge, Web Speech read-aloud, jsPDF reports,
// complaint letter modal, and safety chatbot.

import { I18N } from "./i18n.js";
import { state, generateReportId, resetAllData } from "./state.js";
import { analyzeWithRules } from "./rules.js";
import { renderRiskGauge, destroyRiskGauge, getGaugeSnapshotDataUrl } from "./gauge.js";
import { speech } from "./speech.js";
import { buildComplaintLetter } from "./letter.js";
import { generateAnalysisPdf, generateLetterPdf } from "./pdf.js";
import { createSampleScreenshot } from "./samples.js";
import { initChat } from "./chat.js";

const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB exact PRD limit
const ALLOWED_TYPES = new Set(["image/jpeg", "image/png"]);

const $ = (id) => document.getElementById(id);
const getDict = () => I18N[state.lang] || I18N.en;

let reportModalInstance = null;
let chatController = null;

function showGlobalAlert(msg, type = "danger") {
  const el = $("globalAlert");
  if (!msg) {
    el.className = "alert d-none mb-3";
    el.textContent = "";
    return;
  }
  el.className = `alert alert-${type} mb-3`;
  el.textContent = msg;
}

function showUploadError(msg) {
  const el = $("uploadError");
  if (!msg) {
    el.classList.add("d-none");
    el.textContent = "";
    return;
  }
  el.textContent = msg;
  el.classList.remove("d-none");
}

function applyTranslations() {
  const t = getDict();
  document.documentElement.lang = state.lang;
  document.title = `${t.brandTitle} — ${t.brandSub}`;

  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (key && typeof t[key] === "string") {
      el.textContent = t[key];
    }
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    const key = el.getAttribute("data-i18n-placeholder");
    if (key && typeof t[key] === "string") {
      el.setAttribute("placeholder", t[key]);
    }
  });

  // Helpline strip contains trusted static links only
  $("helplineStripText").innerHTML = t.helplineStrip;

  document.querySelectorAll(".sc-lang-btn").forEach((btn) => {
    const active = btn.getAttribute("data-lang") === state.lang;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  });

  if (state.analysis) {
    // Re-render localized labels cleanly; if basic rule check, re-localize reasons/advice immediately!
    if (state.analysis.mode === "basic_check" && state.extractedText.trim()) {
      const localRule = analyzeWithRules({
        text: state.extractedText,
        sender: state.analysis.extractedSender,
        lang: state.lang,
      });
      state.analysis = {
        ...state.analysis,
        score: localRule.score,
        riskLevel: localRule.riskLevel,
        scamTypes: localRule.scamTypes,
        extractedSender: localRule.extractedSender,
        extractedLinks: localRule.extractedLinks,
        reasons: localRule.reasons,
        consequences: localRule.consequenceText,
        advice: localRule.advice,
        notice: state.analysis.needsManualText ? t.basicNoticeNeedText : t.basicNoticeText,
      };
    }
    renderAnalysisResult();
  }

  if (chatController) chatController.refreshLang();
  syncLetterLangAndPreview(false);
}

function ensureConsent() {
  const consentBox = $("consentBox");
  const consentErr = $("consentError");
  if (state.consent) {
    consentBox.classList.remove("needs-consent");
    consentErr.classList.add("d-none");
    return true;
  }
  consentBox.classList.add("needs-consent");
  consentErr.classList.remove("d-none");
  consentBox.scrollIntoView({ behavior: "smooth", block: "center" });
  return false;
}

function handleSelectedFile(file) {
  const t = getDict();
  showUploadError("");
  showGlobalAlert("");

  if (!file) return;
  if (!ensureConsent()) return;

  const mime = (file.type || "").toLowerCase();
  const extOk = /\.(jpe?g|png)$/i.test(file.name || "");
  if (!ALLOWED_TYPES.has(mime) && !extOk) {
    showUploadError(t.wrongTypeError);
    return;
  }
  if (file.size > MAX_FILE_BYTES) {
    showUploadError(t.fileTooLargeError);
    return;
  }

  const normalizedMime = mime === "image/png" || /\.png$/i.test(file.name || "") ? "image/png" : "image/jpeg";
  const reader = new FileReader();
  reader.onload = () => {
    const dataUrl = String(reader.result || "");
    const comma = dataUrl.indexOf(",");
    state.imageFile = file;
    state.imageDataUrl = dataUrl;
    state.imageBase64 = comma >= 0 ? dataUrl.slice(comma + 1) : "";
    state.imageMimeType = normalizedMime;

    $("previewImg").src = dataUrl;
    const kb = (file.size / 1024).toFixed(0);
    const sizeStr = file.size >= 1024 * 1024 ? `${(file.size / (1024 * 1024)).toFixed(2)} MB` : `${kb} KB`;
    $("previewMeta").textContent = `${file.name} (${sizeStr})`;
    $("previewWrap").classList.remove("d-none");
  };
  reader.onerror = () => {
    showUploadError(t.wrongTypeError);
  };
  reader.readAsDataURL(file);
}

function clearImage() {
  state.imageFile = null;
  state.imageDataUrl = "";
  state.imageBase64 = "";
  state.imageMimeType = "";
  $("previewImg").removeAttribute("src");
  $("previewWrap").classList.add("d-none");
  $("galleryInput").value = "";
  $("cameraInput").value = "";
  showUploadError("");
}

function setLoadingState(loading) {
  state.isAnalyzing = loading;
  $("analyzeBtn").disabled = loading;
  $("reanalyzeBtn").disabled = loading;
  $("resultEmpty").classList.toggle("d-none", loading || Boolean(state.analysis));
  $("resultContent").classList.toggle("d-none", loading || !state.analysis);
  $("resultLoading").classList.toggle("d-none", !loading);
}

async function runAnalysis({ useImage = true, forceBasicCheck = false } = {}) {
  const t = getDict();
  showGlobalAlert("");
  showUploadError("");

  const textVal = $("extractedTextInput").value.trim();
  const sendingImage = useImage && Boolean(state.imageBase64);

  if (sendingImage && !ensureConsent()) return;
  if (!sendingImage && !textVal) {
    showUploadError(t.emptyInputError);
    return;
  }
  if (!state.consent && sendingImage) return;

  speech.stop();
  setLoadingState(true);

  try {
    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        lang: state.lang,
        consent: true,
        imageBase64: sendingImage ? state.imageBase64 : "",
        mimeType: sendingImage ? state.imageMimeType : "",
        userText: textVal,
        forceBasicCheck,
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Analysis failed.");
    }

    state.analysis = data;
    state.reportId = generateReportId();
    state.analyzedAt = new Date();
    if (data.extractedText && !textVal) {
      state.extractedText = data.extractedText;
      $("extractedTextInput").value = data.extractedText;
    } else {
      state.extractedText = textVal || data.extractedText || "";
    }

    setLoadingState(false);
    renderAnalysisResult();
    $("step3Heading").scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (err) {
    // Graceful client-side rule fallback if server/network failed and we have text
    if (textVal) {
      const localRule = analyzeWithRules({ text: textVal, lang: state.lang });
      state.analysis = {
        mode: "basic_check",
        fallbackReason: "offline_fallback",
        needsManualText: false,
        extractedText: textVal,
        extractedSender: localRule.extractedSender,
        extractedLinks: localRule.extractedLinks,
        score: localRule.score,
        riskLevel: localRule.riskLevel,
        scamTypes: localRule.scamTypes,
        reasons: localRule.reasons,
        consequences: localRule.consequenceText,
        advice: localRule.advice,
        notice:
          state.lang === "hi"
            ? "सर्वर से संपर्क नहीं हो सका — ऑफलाइन बेसिक जांच (केवल नियम) दिखाई जा रही है।"
            : state.lang === "kn"
            ? "ಸರ್ವರ್ ಸಂಪರ್ಕ ಸಾಧ್ಯವಾಗಲಿಲ್ಲ — ಆಫ್‌ಲೈನ್ ಬೇಸಿಕ್ ಚೆಕ್ (ನಿಯಮಗಳು ಮಾತ್ರ) ತೋರಿಸಲಾಗುತ್ತಿದೆ."
            : "Could not reach the server — showing offline Basic Check (fixed rules only).",
      };
      state.reportId = generateReportId();
      state.analyzedAt = new Date();
      state.extractedText = textVal;
      setLoadingState(false);
      renderAnalysisResult();
    } else {
      setLoadingState(false);
      showGlobalAlert(err.message || "Unable to analyze right now. Please try again.");
    }
  }
}

function renderAnalysisResult() {
  const t = getDict();
  const a = state.analysis;
  if (!a) return;

  $("resultEmpty").classList.add("d-none");
  $("resultLoading").classList.add("d-none");
  $("resultContent").classList.remove("d-none");

  // Detected sender
  $("detectedSenderText").textContent = a.extractedSender || t.senderUnknown;

  // Mode pill
  const modePill = $("modePill");
  modePill.classList.remove("d-none", "mode-ai", "mode-basic");
  if (a.mode === "ai") {
    modePill.classList.add("mode-ai");
    modePill.innerHTML = `<i class="bi bi-cpu-fill" aria-hidden="true"></i> ${t.modeAiLabel}`;
  } else {
    modePill.classList.add("mode-basic");
    modePill.innerHTML = `<i class="bi bi-shield-fill-exclamation" aria-hidden="true"></i> ${t.modeBasicLabel}`;
  }

  // Fallback banner
  const fb = $("fallbackNotice");
  if (a.notice) {
    fb.textContent = a.notice;
    fb.classList.remove("d-none");
  } else {
    fb.classList.add("d-none");
  }

  // Gauge shell colour + icon + accessible text (NEVER says "Safe"!)
  const shell = $("gaugeShell");
  shell.classList.remove("risk-low", "risk-suspicious", "risk-high");
  shell.classList.add(`risk-${a.riskLevel}`);

  const badgeIcon = $("riskBadgeIcon");
  const badgeText = $("riskBadgeText");
  if (a.riskLevel === "high") {
    badgeIcon.className = "bi bi-exclamation-octagon-fill";
    badgeText.textContent = t.riskHighLabel;
  } else if (a.riskLevel === "suspicious") {
    badgeIcon.className = "bi bi-exclamation-triangle-fill";
    badgeText.textContent = t.riskSuspiciousLabel;
  } else {
    badgeIcon.className = "bi bi-shield-check";
    badgeText.textContent = t.riskLowLabel;
  }

  $("gaugeScoreNum").textContent = String(a.score ?? 0);
  renderRiskGauge($("riskGaugeCanvas"), a.score ?? 0, a.riskLevel);

  // Scam type chips
  const tagsWrap = $("scamTagsWrap");
  tagsWrap.innerHTML = "";
  (a.scamTypes || []).forEach((cat) => {
    const tag = document.createElement("span");
    tag.className = "sc-scam-tag";
    tag.textContent = t.scamTypeLabels?.[cat] || cat;
    tagsWrap.appendChild(tag);
  });

  // High risk urgent callout
  $("highRiskAlertBox").classList.toggle("d-none", a.riskLevel !== "high");

  // Reasons list
  const reasonsList = $("reasonsList");
  reasonsList.innerHTML = "";
  (a.reasons || []).forEach((r) => {
    const li = document.createElement("li");
    li.textContent = r;
    reasonsList.appendChild(li);
  });

  // Consequences
  const consBox = $("consequencesBox");
  const consList = $("consequencesList");
  consList.innerHTML = "";
  if (a.consequences && a.consequences.length > 0) {
    consBox.classList.remove("d-none");
    a.consequences.forEach((c) => {
      const li = document.createElement("li");
      li.textContent = c;
      consList.appendChild(li);
    });
  } else {
    consBox.classList.add("d-none");
  }

  // Defanged links (NEVER clickable!)
  const linksEl = $("linksContainer");
  linksEl.innerHTML = "";
  const links = a.extractedLinks || [];
  if (links.length === 0) {
    const p = document.createElement("div");
    p.className = "text-secondary";
    p.textContent = t.noLinksFound;
    linksEl.appendChild(p);
  } else {
    links.forEach((l) => {
      const item = document.createElement("div");
      item.className = `sc-link-item ${l.suspicious ? "suspicious" : ""}`;
      const urlSpan = document.createElement("span");
      urlSpan.className = "sc-link-url";
      urlSpan.textContent = l.defanged || l.url;
      const metaSpan = document.createElement("span");
      metaSpan.className = `small fw-semibold ${l.official ? "text-success" : l.suspicious ? "text-danger" : "text-secondary"}`;
      metaSpan.textContent = l.official ? t.officialDomainTag : l.suspicious ? t.suspiciousLinkTag : "Link";
      item.append(urlSpan, metaSpan);
      linksEl.appendChild(item);
    });
  }

  // Advice
  const adviceList = $("adviceList");
  adviceList.innerHTML = "";
  (a.advice || []).forEach((step) => {
    const li = document.createElement("li");
    li.textContent = step;
    adviceList.appendChild(li);
  });
}

function buildResultReadAloudText() {
  const t = getDict();
  const a = state.analysis;
  if (!a) return "";
  const verdict =
    a.riskLevel === "high"
      ? t.riskHighLabel
      : a.riskLevel === "suspicious"
      ? t.riskSuspiciousLabel
      : t.riskLowLabel;
  return [
    `${t.pdf.scoreLabel}: ${a.score} / 100. ${verdict}.`,
    a.reasons?.length ? `${t.reasonsTitle}: ${a.reasons.join(" ")}` : "",
    a.consequences?.length ? `${t.consequencesTitle}: ${a.consequences.join(" ")}` : "",
    a.advice?.length ? `${t.adviceTitle}: ${a.advice.join(" ")}` : "",
  ]
    .filter(Boolean)
    .join(" ");
}

function updateSpeechButtons({ state: spState, activeId, notice }) {
  const t = getDict();
  const noticeEl = $("speechNotice");
  if (notice) {
    noticeEl.textContent = notice;
    noticeEl.classList.remove("d-none");
  } else if (spState === "idle") {
    noticeEl.classList.add("d-none");
  }

  const resActive = activeId === "result";
  $("resultPauseBtn").disabled = !(resActive && (spState === "playing" || spState === "paused"));
  $("resultStopBtn").disabled = !(resActive && spState !== "idle");
  $("resultPauseBtn").querySelector("span").textContent =
    resActive && spState === "paused" ? t.btnResume : t.btnPause;

  const letActive = activeId === "letter";
  $("letterPauseBtn").disabled = !(letActive && (spState === "playing" || spState === "paused"));
  $("letterStopBtn").disabled = !(letActive && spState !== "idle");
  $("letterPauseBtn").querySelector("span").textContent =
    letActive && spState === "paused" ? t.btnResume : t.btnPause;
}

function openReportModal() {
  if (!reportModalInstance) {
    reportModalInstance = new window.bootstrap.Modal($("reportModal"));
  }

  // Pre-fill date/time, sender, and short description from analysis
  if (!$("repDateTime").value) {
    const now = new Date();
    const localIso = new Date(now.getTime() - now.getTimezoneOffset() * 60000).toISOString().slice(0, 16);
    $("repDateTime").value = localIso;
  }
  if (!$("repSender").value && state.analysis?.extractedSender) {
    $("repSender").value = state.analysis.extractedSender;
  }
  if (!$("repDesc").value && state.analysis) {
    const t = getDict();
    const tags = (state.analysis.scamTypes || []).map((c) => t.scamTypeLabels?.[c] || c).join(", ");
    $("repDesc").value = tags
      ? `Received a suspicious message flagged for: ${tags} (Risk score ${state.analysis.score}/100).`
      : `Received a suspicious message (Risk score ${state.analysis.score}/100).`;
  }

  // Default loss state smartly based on user choice (or default unchecked so user explicitly picks)
  state.letterLang = state.lang;
  $("letterLangSelect").value = state.letterLang;
  syncLetterLangAndPreview(true);
  reportModalInstance.show();
}

function syncPortalVisibility() {
  const isYes = state.lossStatus === "yes";
  const isNo = state.lossStatus === "no";
  $("portalYesBox").classList.toggle("d-none", !isYes);
  $("portalNoBox").classList.toggle("d-none", !isNo);
  $("lossMoneyFields").classList.toggle("d-none", !isYes);
}

function syncLetterLangAndPreview(forceRebuild = false) {
  if (state.letterDirty && !forceRebuild) return;
  const letterText = buildComplaintLetter({
    lang: $("letterLangSelect").value || state.lang,
    lossStatus: state.lossStatus || "no",
    name: $("repName").value,
    phone: $("repPhone").value,
    address: $("repAddress").value,
    station: $("repStation").value,
    dateTime: $("repDateTime").value,
    sender: $("repSender").value,
    amount: $("repAmount").value,
    txnId: $("repTxnId").value,
    description: $("repDesc").value,
    analysis: state.analysis,
    reportId: state.reportId,
    extractedText: $("extractedTextInput").value || state.extractedText,
  });
  $("letterEditor").value = letterText;
  state.letterDirty = false;
}

function wireEvents() {
  // Language switcher
  document.querySelectorAll(".sc-lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.lang = btn.getAttribute("data-lang") || "en";
      state.letterLang = state.lang;
      $("letterLangSelect").value = state.lang;
      speech.stop();
      applyTranslations();
    });
  });

  // Consent checkbox
  $("consentCheck").addEventListener("change", (e) => {
    state.consent = Boolean(e.target.checked);
    if (state.consent) {
      $("consentBox").classList.remove("needs-consent");
      $("consentError").classList.add("d-none");
    }
  });

  // Camera & Gallery buttons
  $("cameraBtn").addEventListener("click", () => {
    if (!ensureConsent()) return;
    $("cameraInput").click();
  });
  $("galleryBtn").addEventListener("click", () => {
    if (!ensureConsent()) return;
    $("galleryInput").click();
  });
  $("cameraInput").addEventListener("change", (e) => handleSelectedFile(e.target.files?.[0]));
  $("galleryInput").addEventListener("change", (e) => handleSelectedFile(e.target.files?.[0]));

  // Drag and Drop
  const dz = $("dropzone");
  ["dragenter", "dragover"].forEach((evName) => {
    dz.addEventListener(evName, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dz.classList.add("dragover");
    });
  });
  ["dragleave", "drop"].forEach((evName) => {
    dz.addEventListener(evName, (e) => {
      e.preventDefault();
      e.stopPropagation();
      dz.classList.remove("dragover");
    });
  });
  dz.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) handleSelectedFile(file);
  });

  $("removeImgBtn").addEventListener("click", clearImage);

  // Sample buttons — auto-consent ONLY for synthetic demo samples? No, still respect UX cleanly:
  // load synthetic screenshot preview + pre-filled text, tick consent automatically with clear visual feedback!
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const kind = btn.getAttribute("data-sample");
      state.consent = true;
      $("consentCheck").checked = true;
      $("consentBox").classList.remove("needs-consent");
      $("consentError").classList.add("d-none");
      showUploadError("");

      const sample = await createSampleScreenshot(kind, state.lang);
      state.imageDataUrl = sample.dataUrl;
      state.imageBase64 = sample.base64;
      state.imageMimeType = sample.mimeType;
      state.extractedText = sample.text;

      $("previewImg").src = sample.dataUrl;
      $("previewMeta").textContent = `${sample.name} (demo)`;
      $("previewWrap").classList.remove("d-none");
      $("extractedTextInput").value = sample.text;

      runAnalysis({ useImage: true });
    });
  });

  // Analyze & Re-analyze
  $("analyzeBtn").addEventListener("click", () => runAnalysis({ useImage: true }));
  $("reanalyzeBtn").addEventListener("click", () => runAnalysis({ useImage: false }));

  // Clear & Start Over (wipes everything from RAM)
  $("clearAllBtn").addEventListener("click", () => {
    speech.stop();
    destroyRiskGauge();
    clearImage();
    resetAllData();
    $("extractedTextInput").value = "";
    $("detectedSenderText").textContent = "—";
    $("resultContent").classList.add("d-none");
    $("resultLoading").classList.add("d-none");
    $("resultEmpty").classList.remove("d-none");
    $("modePill").classList.add("d-none");
    $("consentCheck").checked = false;
    state.consent = false;
    showGlobalAlert("");
    if (chatController) chatController.refreshLang();
  });

  // Read aloud controls — Results
  speech.onStateChange = updateSpeechButtons;
  $("resultPlayBtn").addEventListener("click", () => {
    speech.play(buildResultReadAloudText(), state.lang, "result", getDict());
  });
  $("resultPauseBtn").addEventListener("click", () => {
    if (speech.state === "paused") speech.resume();
    else speech.pause();
  });
  $("resultStopBtn").addEventListener("click", () => speech.stop());

  // PDF Download — Analysis Report
  $("downloadPdfBtn").addEventListener("click", async () => {
    if (!state.analysis) return;
    const t = getDict();
    const btn = $("downloadPdfBtn");
    const labelSpan = btn.querySelector("span");
    const prev = labelSpan.textContent;
    btn.disabled = true;
    labelSpan.textContent = t.pdfGenerating;
    try {
      await generateAnalysisPdf({
        analysis: state.analysis,
        extractedText: $("extractedTextInput").value || state.extractedText,
        imageDataUrl: state.imageDataUrl,
        gaugeDataUrl: getGaugeSnapshotDataUrl($("riskGaugeCanvas")),
        reportId: state.reportId,
        analyzedAt: state.analyzedAt,
        t,
      });
    } catch (err) {
      showGlobalAlert(`PDF error: ${err.message || "Could not generate report."}`);
    } finally {
      btn.disabled = false;
      labelSpan.textContent = prev;
    }
  });

  // Report Modal
  $("fileReportBtn").addEventListener("click", openReportModal);
  document.querySelectorAll('input[name="lossStatus"]').forEach((radio) => {
    radio.addEventListener("change", (e) => {
      state.lossStatus = e.target.value;
      syncPortalVisibility();
      syncLetterLangAndPreview(true);
    });
  });

  [
    "repName",
    "repPhone",
    "repStation",
    "repAddress",
    "repDateTime",
    "repSender",
    "repAmount",
    "repTxnId",
    "repDesc",
    "letterLangSelect",
  ].forEach((id) => {
    $(id).addEventListener("input", () => syncLetterLangAndPreview(false));
    $(id).addEventListener("change", () => syncLetterLangAndPreview(true));
  });

  $("letterEditor").addEventListener("input", () => {
    state.letterDirty = true;
  });

  $("refreshLetterBtn").addEventListener("click", () => syncLetterLangAndPreview(true));

  // Read aloud controls — Complaint Letter
  $("letterPlayBtn").addEventListener("click", () => {
    speech.play($("letterEditor").value, $("letterLangSelect").value || state.lang, "letter", getDict());
  });
  $("letterPauseBtn").addEventListener("click", () => {
    if (speech.state === "paused") speech.resume();
    else speech.pause();
  });
  $("letterStopBtn").addEventListener("click", () => speech.stop());

  // Letter Export Actions
  $("copyLetterBtn").addEventListener("click", async () => {
    const t = getDict();
    try {
      await navigator.clipboard.writeText($("letterEditor").value);
      const span = $("copyLetterBtn").querySelector("span");
      span.textContent = t.btnCopied;
      setTimeout(() => {
        span.textContent = t.btnCopyLetter;
      }, 1800);
    } catch {
      $("letterEditor").select();
      document.execCommand("copy");
    }
  });

  $("downloadLetterTxtBtn").addEventListener("click", () => {
    const blob = new Blob([$("letterEditor").value], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `SAFE-CLICK-AI-Complaint-Letter-${state.reportId || "draft"}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  });

  $("downloadLetterPdfBtn").addEventListener("click", async () => {
    const btn = $("downloadLetterPdfBtn");
    btn.disabled = true;
    try {
      const lang = $("letterLangSelect").value || state.lang;
      const title =
        lang === "hi"
          ? "साइबर क्राइम शिकायत पत्र"
          : lang === "kn"
          ? "ಸೈಬರ್ ಕ್ರೈಮ್ ದೂರು ಪತ್ರ"
          : "Cyber Crime Complaint Letter";
      await generateLetterPdf({
        letterText: $("letterEditor").value,
        reportId: state.reportId,
        title,
      });
    } catch (err) {
      showGlobalAlert(`PDF error: ${err.message}`);
    } finally {
      btn.disabled = false;
    }
  });

  $("printLetterBtn").addEventListener("click", () => {
    const w = window.open("", "_blank", "width=820,height=900");
    if (!w) return;
    const escaped = $("letterEditor").value
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
    w.document.write(
      `<!doctype html><html><head><meta charset="utf-8"><title>Complaint Letter</title><style>body{font-family:'Noto Sans','Noto Sans Devanagari','Noto Sans Kannada',sans-serif;white-space:pre-wrap;line-height:1.75;padding:36px;font-size:14px;color:#0f172a;}</style></head><body>${escaped}</body></html>`
    );
    w.document.close();
    w.focus();
    setTimeout(() => w.print(), 250);
  });

  // Chatbot
  chatController = initChat({ state, getDict });
}

document.addEventListener("DOMContentLoaded", () => {
  wireEvents();
  applyTranslations();
});
