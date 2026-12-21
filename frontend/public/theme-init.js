// Applies the saved / preferred theme before first paint (no flash). Separate file so the strict CSP (script-src 'self')
// holds. Same rule as src/lib/theme.tsx: saved choice ("light" | "dark" | "system") → OS setting for "system" → day.
(function () {
  var t = "light";
  try {
    var p = localStorage.getItem("siem.theme");
    if (p === "system") p = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    if (p === "light" || p === "dark") t = p;
  } catch (e) {}
  var el = document.documentElement;
  el.classList.remove("light", "dark");
  el.classList.add(t);
  try {
    var m = document.querySelector('meta[name="theme-color"]');
    if (m) m.setAttribute("content", t === "light" ? "#F8FAFC" : "#111827");
  } catch (e) {}
})();
