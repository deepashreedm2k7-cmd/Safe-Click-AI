// High-DPI jsPDF report & complaint letter generator with TRUE Hindi (Devanagari) and Kannada shaping.
// Renders pages onto an offscreen Canvas 2D using loaded Noto Sans / Devanagari / Kannada fonts so
// complex Indic scripts (matras, conjuncts, ottakshara) shape perfectly via the browser's HarfBuzz/DirectWrite
// engine — completely avoiding jsPDF's broken native Indic glyph reordering bug!

const PAGE_W = 1240; // ~150 DPI A4 width (210mm)
const PAGE_H = 1754; // ~150 DPI A4 height (297mm)
const MARGIN_X = 76;
const CONTENT_W = PAGE_W - MARGIN_X * 2;
const FONT_STACK = '"Noto Sans", "Noto Sans Devanagari", "Noto Sans Kannada", sans-serif';

async function ensureIndicFontsLoaded() {
  if (!document.fonts) return;
  try {
    await Promise.all([
      document.fonts.load(`400 22px "Noto Sans"`),
      document.fonts.load(`700 22px "Noto Sans"`),
      document.fonts.load(`400 22px "Noto Sans Devanagari"`),
      document.fonts.load(`700 22px "Noto Sans Devanagari"`),
      document.fonts.load(`400 22px "Noto Sans Kannada"`),
      document.fonts.load(`700 22px "Noto Sans Kannada"`),
    ]);
    await document.fonts.ready;
  } catch {
    // Proceed with available fallback fonts
  }
}

function loadImage(dataUrl) {
  return new Promise((resolve) => {
    if (!dataUrl) return resolve(null);
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = () => resolve(null);
    img.src = dataUrl;
  });
}

function wrapTextLines(ctx, text, maxWidth) {
  const paragraphs = String(text || "").split(/\r?\n/);
  const lines = [];
  for (const para of paragraphs) {
    const trimmed = para.trimEnd();
    if (!trimmed) {
      lines.push("");
      continue;
    }
    const words = trimmed.split(/\s+/);
    let current = "";
    for (const word of words) {
      const test = current ? `${current} ${word}` : word;
      if (ctx.measureText(test).width <= maxWidth) {
        current = test;
      } else {
        if (current) lines.push(current);
        // Handle extremely long unbroken URLs / tokens
        if (ctx.measureText(word).width > maxWidth) {
          let chunk = "";
          for (const ch of word) {
            if (ctx.measureText(chunk + ch).width <= maxWidth) {
              chunk += ch;
            } else {
              if (chunk) lines.push(chunk);
              chunk = ch;
            }
          }
          current = chunk;
        } else {
          current = word;
        }
      }
    }
    if (current) lines.push(current);
  }
  return lines;
}

class CanvasPdfBuilder {
  constructor() {
    this.pages = [];
    this.canvas = null;
    this.ctx = null;
    this.y = 0;
    this.addPage();
  }

  addPage() {
    const canvas = document.createElement("canvas");
    canvas.width = PAGE_W;
    canvas.height = PAGE_H;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, PAGE_W, PAGE_H);
    this.pages.push(canvas);
    this.canvas = canvas;
    this.ctx = ctx;
    this.y = 70;
  }

  ensureSpace(neededPx) {
    if (this.y + neededPx > PAGE_H - 90) {
      this.addPage();
    }
  }

  drawSectionHeader(title, accentColor = "#0f2744") {
    this.ensureSpace(64);
    const ctx = this.ctx;
    ctx.fillStyle = accentColor;
    ctx.fillRect(MARGIN_X, this.y, 7, 30);
    ctx.font = `700 24px ${FONT_STACK}`;
    ctx.fillStyle = accentColor;
    ctx.textBaseline = "top";
    ctx.fillText(title, MARGIN_X + 18, this.y + 1);
    this.y += 42;
  }

  drawTextBlock(text, { size = 19, weight = 400, color = "#1e293b", lineHeight = 32, indent = 0, boxBg = null, boxBorder = null } = {}) {
    const ctx = this.ctx;
    ctx.font = `${weight} ${size}px ${FONT_STACK}`;
    ctx.textBaseline = "top";
    const padX = boxBg ? 20 : 0;
    const padY = boxBg ? 16 : 0;
    const lines = wrapTextLines(ctx, text, CONTENT_W - indent - padX * 2);

    if (boxBg) {
      // Chunk large boxes cleanly across pages if needed
      let idx = 0;
      while (idx < lines.length) {
        const availLines = Math.max(2, Math.floor((PAGE_H - 110 - this.y - padY * 2) / lineHeight));
        const slice = lines.slice(idx, idx + availLines);
        const boxH = slice.length * lineHeight + padY * 2;
        if (idx > 0 || boxH > PAGE_H - 110 - this.y) {
          if (PAGE_H - 110 - this.y < 140) this.addPage();
        }
        const fitLines = Math.max(1, Math.floor((PAGE_H - 110 - this.y - padY * 2) / lineHeight));
        const chunk = lines.slice(idx, idx + fitLines);
        const h = chunk.length * lineHeight + padY * 2;
        ctx.fillStyle = boxBg;
        ctx.strokeStyle = boxBorder || "#cbd5e1";
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.roundRect(MARGIN_X + indent, this.y, CONTENT_W - indent, h, 12);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = color;
        ctx.font = `${weight} ${size}px ${FONT_STACK}`;
        let cy = this.y + padY;
        for (const line of chunk) {
          ctx.fillText(line, MARGIN_X + indent + padX, cy);
          cy += lineHeight;
        }
        this.y += h + 18;
        idx += chunk.length;
        if (idx < lines.length) this.addPage();
      }
      return;
    }

    for (const line of lines) {
      this.ensureSpace(lineHeight + 4);
      ctx.fillStyle = color;
      ctx.font = `${weight} ${size}px ${FONT_STACK}`;
      ctx.fillText(line, MARGIN_X + indent, this.y);
      this.y += lineHeight;
    }
    this.y += 10;
  }

  drawBullets(items = [], { size = 19, color = "#1e293b", lineHeight = 31, bulletColor = "#1b5e9a" } = {}) {
    const ctx = this.ctx;
    for (const item of items) {
      const clean = String(item || "").trim();
      if (!clean) continue;
      ctx.font = `400 ${size}px ${FONT_STACK}`;
      const lines = wrapTextLines(ctx, clean, CONTENT_W - 34);
      this.ensureSpace(Math.min(lines.length * lineHeight + 10, 220));

      ctx.fillStyle = bulletColor;
      ctx.beginPath();
      ctx.arc(MARGIN_X + 10, this.y + 13, 4.5, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = color;
      ctx.font = `400 ${size}px ${FONT_STACK}`;
      ctx.textBaseline = "top";
      for (const line of lines) {
        this.ensureSpace(lineHeight + 4);
        ctx.fillText(line, MARGIN_X + 28, this.y);
        this.y += lineHeight;
      }
      this.y += 8;
    }
    this.y += 10;
  }

  toJsPdf({ title = "SAFE CLICK-AI Report", footerLabel = "SAFE CLICK-AI" } = {}) {
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ orientation: "portrait", unit: "mm", format: "a4", compress: true });
    doc.setProperties({ title, creator: "SAFE CLICK-AI" });

    const total = this.pages.length;
    this.pages.forEach((canvas, idx) => {
      const ctx = canvas.getContext("2d");
      ctx.strokeStyle = "#cbd5e1";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(MARGIN_X, PAGE_H - 64);
      ctx.lineTo(PAGE_W - MARGIN_X, PAGE_H - 64);
      ctx.stroke();

      ctx.font = `400 15px ${FONT_STACK}`;
      ctx.fillStyle = "#64748b";
      ctx.textBaseline = "top";
      ctx.fillText(`${footerLabel} • 1930 | cybercrime.gov.in | sancharsaathi.gov.in`, MARGIN_X, PAGE_H - 50);

      const pageText = `${idx + 1} / ${total}`;
      const pw = ctx.measureText(pageText).width;
      ctx.fillText(pageText, PAGE_W - MARGIN_X - pw, PAGE_H - 50);

      if (idx > 0) doc.addPage();
      const imgData = canvas.toDataURL("image/jpeg", 0.92);
      doc.addImage(imgData, "JPEG", 0, 0, 210, 297, undefined, "FAST");
    });

    return doc;
  }
}

export async function generateAnalysisPdf({
  analysis,
  extractedText,
  imageDataUrl,
  gaugeDataUrl,
  reportId,
  analyzedAt,
  t,
}) {
  if (!window.jspdf || !window.jspdf.jsPDF) {
    throw new Error("jsPDF library not loaded");
  }
  await ensureIndicFontsLoaded();

  const b = new CanvasPdfBuilder();
  const ctx = b.ctx;

  // Header Banner
  ctx.fillStyle = "#0f2744";
  ctx.fillRect(0, 0, PAGE_W, 138);
  ctx.fillStyle = "#2b7bc0";
  ctx.fillRect(0, 138, PAGE_W, 6);

  ctx.font = `700 32px ${FONT_STACK}`;
  ctx.fillStyle = "#ffffff";
  ctx.textBaseline = "top";
  ctx.fillText(t.pdf.title, MARGIN_X, 34);

  const whenStr = (analyzedAt || new Date()).toLocaleString("en-IN", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
  const modeStr = analysis.mode === "ai" ? t.modeAiLabel : t.modeBasicLabel;
  ctx.font = `400 18px ${FONT_STACK}`;
  ctx.fillStyle = "#cbd5e1";
  ctx.fillText(`${t.pdf.reportId}: ${reportId}   |   ${t.pdf.dateTime}: ${whenStr}`, MARGIN_X, 88);

  b.y = 172;

  // Risk summary panel + Chart.js gauge snapshot
  const colors =
    analysis.riskLevel === "high"
      ? { bg: "#fef1f1", border: "#dc2626", fg: "#a31616", label: t.riskHighLabel }
      : analysis.riskLevel === "suspicious"
      ? { bg: "#fff8e6", border: "#d97706", fg: "#92400e", label: t.riskSuspiciousLabel }
      : { bg: "#ebf9f6", border: "#0f766e", fg: "#0f6b5f", label: t.riskLowLabel };

  const summaryH = 228;
  ctx.fillStyle = colors.bg;
  ctx.strokeStyle = colors.border;
  ctx.lineWidth = 3;
  ctx.beginPath();
  ctx.roundRect(MARGIN_X, b.y, CONTENT_W, summaryH, 16);
  ctx.fill();
  ctx.stroke();

  const gaugeImg = await loadImage(gaugeDataUrl);
  if (gaugeImg) {
    ctx.drawImage(gaugeImg, MARGIN_X + 24, b.y + 30, 290, 165);
  }
  const textX = gaugeImg ? MARGIN_X + 345 : MARGIN_X + 34;

  ctx.font = `700 46px ${FONT_STACK}`;
  ctx.fillStyle = colors.fg;
  ctx.fillText(`${analysis.score} / 100`, textX, b.y + 30);

  ctx.font = `700 24px ${FONT_STACK}`;
  const labelLines = wrapTextLines(ctx, colors.label, CONTENT_W - (textX - MARGIN_X) - 24);
  let ly = b.y + 92;
  for (const l of labelLines.slice(0, 2)) {
    ctx.fillText(l, textX, ly);
    ly += 34;
  }

  ctx.font = `600 17px ${FONT_STACK}`;
  ctx.fillStyle = "#334155";
  ctx.fillText(`${t.pdf.mode}: ${modeStr}`, textX, b.y + 160);
  ctx.fillText(
    `${t.pdf.sender}: ${analysis.extractedSender || t.senderUnknown}`,
    textX,
    b.y + 188
  );

  b.y += summaryH + 34;

  // Screenshot Preview (if available)
  if (imageDataUrl) {
    const shotImg = await loadImage(imageDataUrl);
    if (shotImg) {
      const maxH = 380;
      const maxW = CONTENT_W - 40;
      const scale = Math.min(maxW / shotImg.width, maxH / shotImg.height, 1.5);
      const dw = Math.round(shotImg.width * scale);
      const dh = Math.round(shotImg.height * scale);

      b.ensureSpace(dh + 84);
      b.drawSectionHeader(t.pdf.screenshot);

      ctx.fillStyle = "#f8fafc";
      ctx.strokeStyle = "#cbd5e1";
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.roundRect(MARGIN_X, b.y, CONTENT_W, dh + 28, 12);
      ctx.fill();
      ctx.stroke();

      const dx = MARGIN_X + Math.round((CONTENT_W - dw) / 2);
      ctx.drawImage(shotImg, dx, b.y + 14, dw, dh);
      b.y += dh + 54;
    }
  }

  // Extracted / Reviewed Message Text
  b.drawSectionHeader(t.pdf.extractedText);
  b.drawTextBlock(extractedText || analysis.extractedText || "—", {
    size: 19,
    lineHeight: 32,
    boxBg: "#f8fafc",
    boxBorder: "#cbd5e1",
  });

  // Links (defanged!)
  b.drawSectionHeader(t.pdf.links);
  const links = analysis.extractedLinks || [];
  if (links.length === 0) {
    b.drawTextBlock(t.noLinksFound, { size: 18, color: "#475569" });
  } else {
    const linkLines = links.map((l) => {
      const tag = l.official ? t.officialDomainTag : l.suspicious ? t.suspiciousLinkTag : "Link";
      return `[${tag}] ${l.defanged || l.url}`;
    });
    b.drawBullets(linkLines, { bulletColor: "#b91c1c" });
  }

  // Reasons
  b.drawSectionHeader(t.pdf.reasons);
  b.drawBullets(analysis.reasons || [], { bulletColor: "#1b5e9a" });

  // Consequences
  if (analysis.consequences && analysis.consequences.length > 0) {
    b.drawSectionHeader(t.pdf.consequences, "#991b1b");
    b.drawBullets(analysis.consequences, { bulletColor: "#b91c1c", color: "#7f1d1d" });
  }

  // Recommended Next Steps
  b.drawSectionHeader(t.pdf.advice, "#0f2744");
  b.drawBullets(analysis.advice || [], { bulletColor: "#0f766e" });

  // Disclaimer
  b.ensureSpace(120);
  b.drawTextBlock(t.pdf.disclaimer, {
    size: 16,
    lineHeight: 26,
    color: "#475569",
    boxBg: "#f1f5f9",
    boxBorder: "#94a3b8",
  });

  const doc = b.toJsPdf({ title: t.pdf.title, footerLabel: "SAFE CLICK-AI Report" });
  doc.save(`SAFE-CLICK-AI-Report-${reportId || "analysis"}.pdf`);
}

export async function generateLetterPdf({ letterText, reportId, title = "Cyber Crime Complaint Letter" }) {
  if (!window.jspdf || !window.jspdf.jsPDF) {
    throw new Error("jsPDF library not loaded");
  }
  await ensureIndicFontsLoaded();

  const b = new CanvasPdfBuilder();
  const ctx = b.ctx;
  ctx.fillStyle = "#0f2744";
  ctx.fillRect(0, 0, PAGE_W, 96);
  ctx.font = `700 26px ${FONT_STACK}`;
  ctx.fillStyle = "#ffffff";
  ctx.textBaseline = "top";
  ctx.fillText(title, MARGIN_X, 34);

  b.y = 128;
  b.drawTextBlock(letterText, { size: 20, lineHeight: 34, color: "#0f172a" });

  const doc = b.toJsPdf({ title, footerLabel: "SAFE CLICK-AI Complaint Letter" });
  doc.save(`SAFE-CLICK-AI-Complaint-Letter-${reportId || "draft"}.pdf`);
}
