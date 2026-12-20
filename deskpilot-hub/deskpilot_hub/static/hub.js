(function () {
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
})();
