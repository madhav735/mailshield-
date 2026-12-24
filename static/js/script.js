document.addEventListener("DOMContentLoaded", () => {
  const toggle = document.getElementById("toggleAdvanced");
  const adv = document.getElementById("advanced");
  if (toggle && adv) {
    toggle.addEventListener("click", () => {
      adv.hidden = !adv.hidden;
      toggle.textContent = (adv.hidden ? "▸" : "▾") + " Advanced (headers, .eml, attachment)";
    });
  }
  const form = document.getElementById("analyzeForm");
  const btn = document.getElementById("analyzeBtn");
  if (form && btn) {
    form.addEventListener("submit", () => { btn.disabled = true; btn.textContent = "Analyzing..."; });
  }
});
