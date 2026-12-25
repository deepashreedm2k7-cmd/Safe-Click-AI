# SAFE CLICK-AI

Multilingual (English, Hindi, Kannada) scam detection website built mobile-first for students, elderly users, and everyday smartphone users.

Upload a screenshot of a suspicious SMS, WhatsApp message, or link to receive a risk score (0–100), warning patterns, consequence alert, next steps, read-aloud audio, a PDF analysis report, an editable cyber crime complaint letter, and Q&A guidance via a safety chatbot.

## Key Features
- **Multilingual UI & AI output**: Instant switch between English (`en`), हिन्दी (`hi`), and ಕನ್ನಡ (`kn`).
- **Screenshot upload + privacy consent**: Supports drag-and-drop, gallery upload, and mobile camera capture (`JPG`/`PNG`, max 5 MB) with explicit consent before upload.
- **Vision AI + deterministic rules**: Uses Google Gemini or Anthropic Claude Vision (via Vercel serverless functions so API keys stay hidden server-side) alongside a shared multilingual fixed-rules engine (`lib/rules.js`).
- **Graceful Basic Check fallback**: If no AI key is configured or the AI service is unavailable/rate-limited, falls back transparently to fixed rules clearly labelled as **Basic Check**.
- **Prompt-injection & secret guardrails**: Screenshot text is strictly analyzed as untrusted data (never instructions). Prompt-injection attempts are flagged as suspicious. The chatbot blocks and warns if users accidentally type OTPs, PINs, or card numbers.
- **Risk never reads "Safe"**: Scores `0–30` always read *"No clear warning signs found"* with independent verification advice.
- **True Hindi & Kannada PDF rendering**: Uses `jsPDF` with self-hosted `Noto Sans`, `Noto Sans Devanagari`, and `Noto Sans Kannada` fonts rendered through the browser's OpenType shaping engine (Canvas 2D) so Indic conjuncts and matras shape cleanly without broken glyphs.
- **Read aloud**: Browser Web Speech API with Play, Pause/Resume, and Stop for results, complaint letters, and chatbot replies (with graceful notice when a device lacks a matching voice).
- **Reporting flow**: Clearly directs users to **1930 + Bank + cybercrime.gov.in** when money is lost (without waiting for the letter) and **Chakshu on sancharsaathi.gov.in** when suspicious but no loss occurred.

## Quick Start (Local)
```bash
npm install
npm run build
npm start
```
Open `http://localhost:3000`.

### Enable Full AI Vision & Chat
Copy `.env.example` to `.env` and add **one** of:
- `GEMINI_API_KEY=...` (default model: `gemini-2.5-flash`)
- `ANTHROPIC_API_KEY=...` (default model: `claude-3-5-sonnet-latest`)

Without an API key, the app runs locally in **Basic Check (Rules Only)** mode — users can try the built-in English/Hindi/Kannada sample screenshots or paste/type message text directly for instant analysis.

## Running Tests
```bash
npm test
```
This runs:
1. `tests/evaluate.mjs` — evaluates `lib/rules.js` against the **108-message labelled dataset** (`tests/eval_dataset.json`, 36 EN + 36 HI + 36 KN) against the PRD targets (`>= 90%` scam recall, `<= 10%` genuine scored High).
2. `tests/test_api.mjs` — validates consent checks, MIME/magic-byte rejection, fallback mode, prompt-injection defense, genuine OTP false-positive dampening, chatbot secret guardrails, Kannada guidance, and per-IP rate limiting.

## Deploy to Vercel
1. Push this folder to GitHub / GitLab / Bitbucket (`.env` is gitignored).
2. Import the repository into [Vercel](https://vercel.com).
3. Under **Settings → Environment Variables**, add `GEMINI_API_KEY` (or `ANTHROPIC_API_KEY`).
4. Deploy — `vercel.json` automatically builds vendor/font assets into `public/` and deploys `api/analyze.js` and `api/chat.js` as serverless functions with strict security headers and CSP.

## Privacy & Scope (v1)
- SAFE CLICK-AI itself stores **no screenshots or personal details** on its server or browser `localStorage`.
- Out of scope in v1: app permission checking, Guardian Mode, automatic message scanning, direct filing on government portals, and user accounts.
