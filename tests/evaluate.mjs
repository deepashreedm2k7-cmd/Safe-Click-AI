// Evaluates lib/rules.js against the 108-message labelled EN/HI/KN dataset
// and checks the exact PRD success measures:
//  - >= 90% of scam samples scored Suspicious (31-69) or High (70-100)
//  - <= 10% of genuine samples scored High (70-100)

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeWithRules } from "../lib/rules.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const dataset = JSON.parse(fs.readFileSync(path.join(__dirname, "eval_dataset.json"), "utf8"));

let totalScams = 0;
let scamsCaught = 0;
let scamsHigh = 0;
let totalGenuine = 0;
let genuineHigh = 0;
let genuineSuspicious = 0;

const perLang = {
  en: { scam: 0, caught: 0, genuine: 0, falseHigh: 0 },
  hi: { scam: 0, caught: 0, genuine: 0, falseHigh: 0 },
  kn: { scam: 0, caught: 0, genuine: 0, falseHigh: 0 },
};

const misses = [];
const falseHighs = [];

const t0 = performance.now();
for (const row of dataset) {
  const res = analyzeWithRules({
    text: row.text,
    sender: row.sender || "",
    lang: row.lang,
  });

  if (row.label === "scam") {
    totalScams += 1;
    perLang[row.lang].scam += 1;
    if (res.riskLevel === "suspicious" || res.riskLevel === "high") {
      scamsCaught += 1;
      perLang[row.lang].caught += 1;
    } else {
      misses.push({ id: row.id, lang: row.lang, type: row.type, score: res.score, text: row.text });
    }
    if (res.riskLevel === "high") scamsHigh += 1;
  } else {
    totalGenuine += 1;
    perLang[row.lang].genuine += 1;
    if (res.riskLevel === "high") {
      genuineHigh += 1;
      perLang[row.lang].falseHigh += 1;
      falseHighs.push({ id: row.id, lang: row.lang, score: res.score, flags: res.ruleFlags.map((f) => f.id) });
    } else if (res.riskLevel === "suspicious") {
      genuineSuspicious += 1;
    }
  }
}
const elapsedMs = performance.now() - t0;

const scamRecallPct = (scamsCaught / totalScams) * 100;
const genuineHighPct = (genuineHigh / totalGenuine) * 100;

console.log("=== SAFE CLICK-AI Evaluation Report ===");
console.log(`Dataset size: ${dataset.length} messages (${totalScams} scams, ${totalGenuine} genuine)`);
console.log(`Total runtime: ${elapsedMs.toFixed(1)} ms (${(elapsedMs / dataset.length).toFixed(2)} ms/msg)`);
console.log(`Scam Recall (Suspicious or High): ${scamsCaught}/${totalScams} (${scamRecallPct.toFixed(1)}%) [Target >= 90%]`);
console.log(`Scam Scored High (70-100):        ${scamsHigh}/${totalScams} (${((scamsHigh / totalScams) * 100).toFixed(1)}%)`);
console.log(`Genuine Scored High (False Pos):  ${genuineHigh}/${totalGenuine} (${genuineHighPct.toFixed(1)}%) [Target <= 10%]`);
console.log(`Genuine Scored Suspicious:        ${genuineSuspicious}/${totalGenuine}`);
console.log("\nPer-language breakdown:");
for (const [lang, s] of Object.entries(perLang)) {
  console.log(
    `  ${lang.toUpperCase()}: scams caught ${s.caught}/${s.scam} (${((s.caught / s.scam) * 100).toFixed(1)}%), genuine High ${s.falseHigh}/${s.genuine}`
  );
}

if (misses.length > 0) {
  console.log("\nMissed scams:");
  for (const m of misses) console.log(`  - [${m.id}] (${m.type}, score=${m.score}): ${m.text}`);
}
if (falseHighs.length > 0) {
  console.log("\nGenuine false Highs:");
  for (const f of falseHighs) console.log(`  - [${f.id}] (score=${f.score}): ${f.flags.join(", ")}`);
}

if (scamRecallPct < 90 || genuineHighPct > 10) {
  console.error("\nFAIL: PRD accuracy targets not met.");
  process.exit(1);
}
console.log("\nPASS: All PRD accuracy targets exceeded!");
