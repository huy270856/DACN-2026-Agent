// Classic script in <head>: sets the theme before the first paint.
(function () {
  let saved = null;
  try { saved = localStorage.getItem("dacn-theme"); } catch { /* storage can be disabled */ }
  const dark = saved ? saved === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.dataset.theme = dark ? "dark" : "light";
})();
