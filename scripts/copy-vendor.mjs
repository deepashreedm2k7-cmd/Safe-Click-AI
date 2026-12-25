// Copies vendor libraries, fonts, and the shared rules engine into public/
// so SAFE CLICK-AI runs reliably with zero CDN dependencies and strict CSP.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function copyFile(srcRel, destRel) {
  const src = path.join(root, srcRel);
  const dest = path.join(root, destRel);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
}

// Shared frontend libraries
copyFile("node_modules/bootstrap/dist/css/bootstrap.min.css", "public/vendor/bootstrap/bootstrap.min.css");
copyFile("node_modules/bootstrap/dist/js/bootstrap.bundle.min.js", "public/vendor/bootstrap/bootstrap.bundle.min.js");
copyFile("node_modules/bootstrap-icons/font/bootstrap-icons.min.css", "public/vendor/bootstrap-icons/bootstrap-icons.min.css");
copyFile("node_modules/bootstrap-icons/font/fonts/bootstrap-icons.woff2", "public/vendor/bootstrap-icons/fonts/bootstrap-icons.woff2");
copyFile("node_modules/bootstrap-icons/font/fonts/bootstrap-icons.woff", "public/vendor/bootstrap-icons/fonts/bootstrap-icons.woff");
copyFile("node_modules/chart.js/dist/chart.umd.js", "public/vendor/chartjs/chart.umd.js");
copyFile("node_modules/jspdf/dist/jspdf.umd.min.js", "public/vendor/jspdf/jspdf.umd.min.js");

// Noto Sans (Latin, Devanagari, Kannada — 400, 600, 700)
const fontFiles = [
  ["@fontsource/noto-sans/files/noto-sans-latin-400-normal.woff2", "noto-sans-latin-400.woff2"],
  ["@fontsource/noto-sans/files/noto-sans-latin-600-normal.woff2", "noto-sans-latin-600.woff2"],
  ["@fontsource/noto-sans/files/noto-sans-latin-700-normal.woff2", "noto-sans-latin-700.woff2"],
  ["@fontsource/noto-sans-devanagari/files/noto-sans-devanagari-devanagari-400-normal.woff2", "noto-sans-devanagari-400.woff2"],
  ["@fontsource/noto-sans-devanagari/files/noto-sans-devanagari-devanagari-600-normal.woff2", "noto-sans-devanagari-600.woff2"],
  ["@fontsource/noto-sans-devanagari/files/noto-sans-devanagari-devanagari-700-normal.woff2", "noto-sans-devanagari-700.woff2"],
  ["@fontsource/noto-sans-kannada/files/noto-sans-kannada-kannada-400-normal.woff2", "noto-sans-kannada-400.woff2"],
  ["@fontsource/noto-sans-kannada/files/noto-sans-kannada-kannada-600-normal.woff2", "noto-sans-kannada-600.woff2"],
  ["@fontsource/noto-sans-kannada/files/noto-sans-kannada-kannada-700-normal.woff2", "noto-sans-kannada-700.woff2"],
];
for (const [src, dest] of fontFiles) {
  copyFile(`node_modules/${src}`, `public/vendor/fonts/${dest}`);
}

// Keep browser rules module in sync with server lib/rules.js
copyFile("lib/rules.js", "public/js/rules.js");

console.log("Vendor assets, Noto fonts (EN/HI/KN), and shared rules synced into public/.");
