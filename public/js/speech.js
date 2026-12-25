// Browser Web Speech API read-aloud controller (Play / Pause / Resume / Stop).
// Handles long-text sentence chunking (avoids Chrome cutoffs) and missing Indic voice notices gracefully.

const LANG_TAGS = {
  en: { bcp47: "en-IN", fallbacks: ["en-GB", "en-US", "en"], label: "English" },
  hi: { bcp47: "hi-IN", fallbacks: ["hi"], label: "Hindi" },
  kn: { bcp47: "kn-IN", fallbacks: ["kn"], label: "Kannada" },
};

class SpeechController {
  constructor() {
    this.synth = typeof window !== "undefined" && "speechSynthesis" in window ? window.speechSynthesis : null;
    this.chunks = [];
    this.index = 0;
    this.activeId = null;
    this.state = "idle"; // "idle" | "playing" | "paused"
    this.onStateChange = null;
    this.activeLang = "en";
    this.selectedVoice = null;
    this.token = 0;
  }

  isSupported() {
    return Boolean(this.synth && typeof window.SpeechSynthesisUtterance === "function");
  }

  pickVoice(lang) {
    if (!this.synth) return { voice: null, exact: false };
    const voices = this.synth.getVoices() || [];
    const cfg = LANG_TAGS[lang] || LANG_TAGS.en;

    const match = (prefix) =>
      voices.find((v) => v.lang && v.lang.toLowerCase().replace("_", "-").startsWith(prefix.toLowerCase()));

    let v = match(cfg.bcp47);
    if (v) return { voice: v, exact: true };

    for (const fb of cfg.fallbacks) {
      v = match(fb);
      if (v) return { voice: v, exact: fb === lang || fb.startsWith(lang) };
    }
    return { voice: voices[0] || null, exact: false };
  }

  splitIntoChunks(text) {
    const clean = String(text || "")
      .replace(/\s+/g, " ")
      .replace(/[•▪◦]/g, ". ")
      .trim();
    if (!clean) return [];
    // Split on English, Devanagari danda (।), and Kannada/general sentence boundaries
    const rawParts = clean.split(/(?<=[.!?।])\s+/);
    const chunks = [];
    let current = "";
    for (const part of rawParts) {
      if ((current + " " + part).trim().length <= 180) {
        current = (current + " " + part).trim();
      } else {
        if (current) chunks.push(current);
        if (part.length > 180) {
          for (let i = 0; i < part.length; i += 160) {
            chunks.push(part.slice(i, i + 160));
          }
          current = "";
        } else {
          current = part;
        }
      }
    }
    if (current) chunks.push(current);
    return chunks;
  }

  emit(notice = "") {
    if (typeof this.onStateChange === "function") {
      this.onStateChange({ state: this.state, activeId: this.activeId, notice });
    }
  }

  play(text, lang = "en", id = "global", i18nDict = null) {
    if (!this.isSupported()) {
      const msg = i18nDict?.speechUnsupported || "Read-aloud is not supported in this browser.";
      this.emit(msg);
      return;
    }

    // If paused on the same block, resume instead of restarting
    if (this.state === "paused" && this.activeId === id) {
      this.resume();
      return;
    }

    this.stop();
    const chunks = this.splitIntoChunks(text);
    if (chunks.length === 0) return;

    this.token += 1;
    const myToken = this.token;
    this.chunks = chunks;
    this.index = 0;
    this.activeId = id;
    this.activeLang = lang;
    this.state = "playing";

    const { voice, exact } = this.pickVoice(lang);
    this.selectedVoice = voice;

    let notice = "";
    if (!exact && lang !== "en") {
      const langLabel = LANG_TAGS[lang]?.label || lang;
      const tpl = i18nDict?.speechNoVoice || "No {lang} voice is installed on this device; reading with the default available voice.";
      notice = tpl.replace("{lang}", langLabel);
    }

    this.emit(notice);
    this.speakNext(myToken);
  }

  speakNext(myToken) {
    if (!this.synth || myToken !== this.token) return;
    if (this.index >= this.chunks.length) {
      this.state = "idle";
      this.activeId = null;
      this.emit("");
      return;
    }

    const cfg = LANG_TAGS[this.activeLang] || LANG_TAGS.en;
    const utter = new window.SpeechSynthesisUtterance(this.chunks[this.index]);
    utter.lang = this.selectedVoice?.lang || cfg.bcp47;
    if (this.selectedVoice) utter.voice = this.selectedVoice;
    utter.rate = this.activeLang === "en" ? 0.96 : 0.9;
    utter.pitch = 1.0;

    utter.onend = () => {
      if (myToken !== this.token) return;
      this.index += 1;
      this.speakNext(myToken);
    };
    utter.onerror = () => {
      if (myToken !== this.token) return;
      this.state = "idle";
      this.activeId = null;
      this.emit("");
    };

    try {
      this.synth.speak(utter);
    } catch {
      this.state = "idle";
      this.activeId = null;
      this.emit("");
    }
  }

  pause() {
    if (!this.synth || this.state !== "playing") return;
    try {
      this.synth.pause();
      this.state = "paused";
      this.emit("");
    } catch {
      // Ignore browser quirks
    }
  }

  resume() {
    if (!this.synth || this.state !== "paused") return;
    try {
      this.synth.resume();
      this.state = "playing";
      this.emit("");
    } catch {
      // Ignore browser quirks
    }
  }

  stop() {
    this.token += 1;
    if (this.synth) {
      try {
        this.synth.cancel();
      } catch {
        // Ignore browser quirks
      }
    }
    this.chunks = [];
    this.index = 0;
    this.activeId = null;
    this.state = "idle";
    this.emit("");
  }
}

export const speech = new SpeechController();
