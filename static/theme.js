(function () {
  var KEY = "om-theme";

  function stored() {
    try {
      return localStorage.getItem(KEY) || "system";
    } catch (_error) {
      return "system";
    }
  }

  function resolved(mode) {
    if (mode === "light" || mode === "dark") return mode;
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  function apply(mode) {
    var next = resolved(mode);
    document.documentElement.setAttribute("data-theme", next);
    document.documentElement.setAttribute("data-theme-mode", mode);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute("content", next === "dark" ? "#09090b" : "#f5f5f7");
    document.querySelectorAll("[data-theme-toggle]").forEach(function (button) {
      var label = mode === "dark" ? "深色" : mode === "light" ? "浅色" : "系统";
      button.setAttribute("aria-label", "外观：" + label);
      button.setAttribute("title", "外观：" + label);
      button.dataset.mode = mode;
      button.dataset.resolved = next;
    });
  }

  function setMode(mode) {
    try {
      localStorage.setItem(KEY, mode);
    } catch (_error) {}
    apply(mode);
  }

  function cycle() {
    var order = ["system", "light", "dark"];
    var next = order[(order.indexOf(stored()) + 1) % order.length];
    setMode(next);
    return next;
  }

  apply(stored());

  window.OMTheme = { get: stored, set: setMode, cycle: cycle, resolved: function () { return resolved(stored()); } };

  window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () {
    if (stored() === "system") apply("system");
  });

  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-theme-toggle]");
    if (button) cycle();
  });
})();
