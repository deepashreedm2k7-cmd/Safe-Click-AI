// Chatbot panel controller (full-screen on mobile, right side panel on laptop).
// Includes client-side secret-data guardrail + per-reply Read Aloud (Play/Pause/Stop).

import { containsSensitiveData } from "./rules.js";
import { speech } from "./speech.js";

export function initChat({ state, getDict, onOpenChange }) {
  const fab = document.getElementById("chatFab");
  const panel = document.getElementById("chatPanel");
  const backdrop = document.getElementById("chatBackdrop");
  const closeBtn = document.getElementById("chatCloseBtn");
  const bodyEl = document.getElementById("chatBody");
  const form = document.getElementById("chatForm");
  const input = document.getElementById("chatInput");
  const sendBtn = document.getElementById("chatSendBtn");
  const chipsEl = document.getElementById("chatQuickChips");

  function setOpen(open) {
    state.chatOpen = open;
    panel.classList.toggle("open", open);
    backdrop.classList.toggle("open", open);
    document.body.classList.toggle("sc-chat-open-mobile", open);
    panel.setAttribute("aria-hidden", open ? "false" : "true");
    if (open) {
      if (state.chatHistory.length === 0) {
        renderMessages();
      }
      setTimeout(() => input.focus(), 180);
    }
    if (typeof onOpenChange === "function") onOpenChange(open);
  }

  function renderChips() {
    const t = getDict();
    chipsEl.innerHTML = "";
    const prompts = [t.chatChip1, t.chatChip2, t.chatChip3, t.chatChip4];
    for (const p of prompts) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "sc-chip-btn";
      btn.textContent = p;
      btn.addEventListener("click", () => {
        input.value = p;
        sendMessage(p);
      });
      chipsEl.appendChild(btn);
    }
  }

  function renderMessages() {
    const t = getDict();
    bodyEl.innerHTML = "";

    // Welcome bubble
    const welcomeDiv = document.createElement("div");
    welcomeDiv.className = "sc-msg assistant";
    const welcomeText = document.createElement("div");
    welcomeText.textContent = t.chatWelcome;
    welcomeDiv.appendChild(welcomeText);
    bodyEl.appendChild(welcomeDiv);

    state.chatHistory.forEach((msg, idx) => {
      const bubble = document.createElement("div");
      bubble.className = `sc-msg ${msg.role}`;
      const textDiv = document.createElement("div");
      textDiv.textContent = msg.content;
      bubble.appendChild(textDiv);

      if (msg.role === "assistant") {
        const tools = document.createElement("div");
        tools.className = "sc-msg-tools";

        if (msg.mode) {
          const badgeWrap = document.createElement("div");
          badgeWrap.style.width = "100%";
          const badge = document.createElement("span");
          badge.className = "sc-mode-pill " + (msg.mode === "ai" ? "mode-ai" : "mode-basic");
          badge.style.fontSize = "0.7rem";
          badge.style.padding = "0.14rem 0.48rem";
          badge.textContent =
            msg.mode === "ai"
              ? t.chatModeAi
              : msg.mode === "guardrail"
              ? t.chatModeGuardrail
              : t.chatModeBasic;
          badgeWrap.appendChild(badge);
          tools.appendChild(badgeWrap);
        }

        const msgId = `chat-${idx}`;
        const playBtn = document.createElement("button");
        playBtn.type = "button";
        playBtn.className = "sc-msg-tool-btn";
        playBtn.textContent = `▶ ${t.btnPlay}`;
        playBtn.addEventListener("click", () => speech.play(msg.content, state.lang, msgId, t));

        const pauseBtn = document.createElement("button");
        pauseBtn.type = "button";
        pauseBtn.className = "sc-msg-tool-btn";
        pauseBtn.textContent = `⏸ ${t.btnPause}`;
        pauseBtn.addEventListener("click", () => {
          if (speech.state === "paused") speech.resume();
          else speech.pause();
        });

        const stopBtn = document.createElement("button");
        stopBtn.type = "button";
        stopBtn.className = "sc-msg-tool-btn";
        stopBtn.textContent = `■ ${t.btnStop}`;
        stopBtn.addEventListener("click", () => speech.stop());

        tools.append(playBtn, pauseBtn, stopBtn);
        bubble.appendChild(tools);
      }

      bodyEl.appendChild(bubble);
    });

    bodyEl.scrollTop = bodyEl.scrollHeight;
  }

  async function sendMessage(rawText) {
    const t = getDict();
    const text = String(rawText || "").trim();
    if (!text) return;

    // Client-side guardrail: never send OTPs, PINs, or card numbers over the network!
    if (containsSensitiveData(text).length > 0) {
      state.chatHistory.push({
        role: "assistant",
        content: t.chatSecretBlocked,
        mode: "guardrail",
      });
      input.value = "";
      renderMessages();
      return;
    }

    state.chatHistory.push({ role: "user", content: text });
    input.value = "";
    sendBtn.disabled = true;
    renderMessages();

    const typing = document.createElement("div");
    typing.className = "sc-msg assistant";
    typing.textContent = "...";
    bodyEl.appendChild(typing);
    bodyEl.scrollTop = bodyEl.scrollHeight;

    try {
      const ctx = state.analysis
        ? {
            score: state.analysis.score,
            riskLevel: state.analysis.riskLevel,
            scamTypes: state.analysis.scamTypes,
            extractedSender: state.analysis.extractedSender,
            extractedLinks: (state.analysis.extractedLinks || []).map((l) => l.defanged || l.url),
            reasons: state.analysis.reasons,
            consequences: state.analysis.consequences,
            extractedText: state.extractedText || state.analysis.extractedText,
          }
        : null;

      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          lang: state.lang,
          messages: state.chatHistory.slice(-10).map((m) => ({ role: m.role, content: m.content })),
          context: ctx,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Chat request failed");
      }
      state.chatHistory.push({
        role: "assistant",
        content: data.reply,
        mode: data.mode || "basic_assistant",
      });
    } catch {
      state.chatHistory.push({
        role: "assistant",
        content:
          state.lang === "hi"
            ? "क्षमा करें, अभी जवाब नहीं मिल सका। पैसे कटने पर तुरंत 1930 पर कॉल करें और cybercrime.gov.in पर शिकायत करें।"
            : state.lang === "kn"
            ? "ಕ್ಷಮಿಸಿ, ಈಗ ಉತ್ತರ ಪಡೆಯಲು ಸಾಧ್ಯವಾಗಲಿಲ್ಲ. ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ ಮತ್ತು cybercrime.gov.in ನಲ್ಲಿ ದೂರು ನೀಡಿ."
            : "Sorry, could not reach the assistant right now. If money was lost, call 1930 immediately and file at cybercrime.gov.in.",
        mode: "basic_assistant",
      });
    } finally {
      sendBtn.disabled = false;
      renderMessages();
    }
  }

  fab.addEventListener("click", () => setOpen(true));
  closeBtn.addEventListener("click", () => setOpen(false));
  backdrop.addEventListener("click", () => setOpen(false));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.chatOpen) setOpen(false);
  });
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    sendMessage(input.value);
  });

  renderChips();

  return {
    open: () => setOpen(true),
    close: () => setOpen(false),
    refreshLang: () => {
      renderChips();
      renderMessages();
    },
  };
}
