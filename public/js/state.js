// Ephemeral in-memory application state.
// Privacy promise: NO screenshots or personal details are ever written to localStorage, cookies, or server storage.

export const state = {
  lang: "en",
  consent: false,
  imageFile: null,
  imageDataUrl: "",
  imageBase64: "",
  imageMimeType: "",
  extractedText: "",
  analysis: null, // Latest analysis object from /api/analyze or basic rule check
  reportId: "",
  analyzedAt: null,
  chatHistory: [],
  chatOpen: false,
  lossStatus: null, // "yes" | "no"
  letterLang: "en",
  letterDirty: false,
  isAnalyzing: false,
};

export function generateReportId() {
  const now = new Date();
  const stamp = `${now.getFullYear()}${String(now.getMonth() + 1).padStart(2, "0")}${String(
    now.getDate()
  ).padStart(2, "0")}-${String(now.getHours()).padStart(2, "0")}${String(now.getMinutes()).padStart(2, "0")}`;
  const rand = Math.random().toString(36).slice(2, 6).toUpperCase();
  return `SC-${stamp}-${rand}`;
}

export function resetAllData() {
  state.imageFile = null;
  state.imageDataUrl = "";
  state.imageBase64 = "";
  state.imageMimeType = "";
  state.extractedText = "";
  state.analysis = null;
  state.reportId = "";
  state.analyzedAt = null;
  state.chatHistory = [];
  state.lossStatus = null;
  state.letterDirty = false;
  state.isAnalyzing = false;
}
