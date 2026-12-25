// Chart.js semicircle risk gauge (0-100) with accessible text/colour states and snapshot export for PDF.

let gaugeChart = null;

function colorForLevel(riskLevel) {
  if (riskLevel === "high") return "#b91c1c";
  if (riskLevel === "suspicious") return "#d97706";
  return "#0f766e";
}

function trackColorForLevel(riskLevel) {
  if (riskLevel === "high") return "#f5d0d0";
  if (riskLevel === "suspicious") return "#f7e3b5";
  return "#c9ebe6";
}

export function renderRiskGauge(canvasEl, score, riskLevel) {
  if (!canvasEl || typeof window.Chart === "undefined") return;
  const safeScore = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
  const remaining = Math.max(0, 100 - safeScore);
  const fill = colorForLevel(riskLevel);
  const track = trackColorForLevel(riskLevel);

  if (gaugeChart) {
    gaugeChart.data.datasets[0].data = [safeScore, remaining];
    gaugeChart.data.datasets[0].backgroundColor = [fill, track];
    gaugeChart.update();
    return;
  }

  gaugeChart = new window.Chart(canvasEl, {
    type: "doughnut",
    data: {
      labels: ["Risk", "Remaining"],
      datasets: [
        {
          data: [safeScore, remaining],
          backgroundColor: [fill, track],
          borderWidth: 0,
          borderRadius: 6,
          hoverOffset: 0,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      rotation: -90,
      circumference: 180,
      cutout: "74%",
      animation: { duration: 480 },
      plugins: {
        legend: { display: false },
        tooltip: { enabled: false },
      },
    },
  });
}

export function destroyRiskGauge() {
  if (gaugeChart) {
    gaugeChart.destroy();
    gaugeChart = null;
  }
}

export function getGaugeSnapshotDataUrl(canvasEl) {
  if (!canvasEl) return "";
  try {
    return canvasEl.toDataURL("image/png");
  } catch {
    return "";
  }
}
