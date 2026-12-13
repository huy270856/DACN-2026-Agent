// Classic script in <head>: sets the theme before the first paint. Dark is the default (TASK 17).
(function () {
  let saved = null;
  try { saved = localStorage.getItem("dacn-theme"); } catch { /* storage can be disabled */ }
  document.documentElement.dataset.theme = saved === "light" ? "light" : "dark";
})();
