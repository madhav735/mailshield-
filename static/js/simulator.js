document.addEventListener("DOMContentLoaded", () => {
  const btn = document.getElementById("simulateBtn");
  const scoreEl = document.getElementById("riskScore");
  const bar = document.getElementById("riskProgress");
  const levelEl = document.getElementById("riskLevel");
  if (!btn) return;

  function update() {
    let total = 0;
    document.querySelectorAll(".risk-option input:checked").forEach(c => {
      total += parseInt(c.dataset.weight, 10) || 0;
    });
    const score = Math.min(100, total);
    const level = score >= 60 ? "high" : score >= 30 ? "medium" : "low";
    scoreEl.textContent = score;
    bar.style.width = score + "%";
    bar.className = "fill " + level;
    levelEl.textContent = level.charAt(0).toUpperCase() + level.slice(1) + " Risk";
  }
  btn.addEventListener("click", update);
  document.querySelectorAll(".risk-option input").forEach(c => c.addEventListener("change", update));
});
