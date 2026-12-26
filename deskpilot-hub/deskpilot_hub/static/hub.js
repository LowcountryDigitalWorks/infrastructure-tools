(function () {
  var STORAGE_KEY = "deskpilot_theme";

  function applyTheme(mode) {
    var root = document.documentElement;
    if (mode === "light") {
      root.setAttribute("data-theme", "light");
    } else if (mode === "dark") {
      root.setAttribute("data-theme", "dark");
    } else {
      root.removeAttribute("data-theme");
    }
  }

  function initTheme() {
    var select = document.querySelector("[data-theme-select]");
    var stored = "";
    try {
      stored = window.localStorage.getItem(STORAGE_KEY) || "system";
    } catch (err) {
      stored = "system";
    }
    if (stored !== "light" && stored !== "dark" && stored !== "system") {
      stored = "system";
    }
    applyTheme(stored);
    if (select) {
      select.value = stored;
      select.addEventListener("change", function () {
        var value = select.value;
        if (value !== "light" && value !== "dark" && value !== "system") {
          value = "system";
        }
        try {
          window.localStorage.setItem(STORAGE_KEY, value);
        } catch (err) {
          /* ignore quota / private mode */
        }
        applyTheme(value);
      });
    }
  }

  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var selector = button.getAttribute("data-copy");
      var node = selector ? document.querySelector(selector) : null;
      if (!node || !navigator.clipboard) {
        return;
      }
      navigator.clipboard.writeText(node.textContent || "");
    });
  });

  function tick() {
    document.querySelectorAll("[data-ttl]").forEach(function (node) {
      var remaining = parseInt(node.getAttribute("data-ttl") || "0", 10);
      if (remaining > 0) {
        remaining -= 1;
        node.setAttribute("data-ttl", String(remaining));
      }
      node.textContent = remaining + "s remaining";
    });
  }
  if (document.querySelector("[data-ttl]")) {
    setInterval(tick, 1000);
  }

  initTheme();
})();