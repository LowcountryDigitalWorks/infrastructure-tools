(function () {
  var COOKIE = "deskpilot_theme";
  var KEY = "deskpilot_theme";
  function allowed(value) {
    return value === "light" || value === "dark" || value === "system";
  }
  function readCookie() {
    var parts = document.cookie ? document.cookie.split(";") : [];
    for (var i = 0; i < parts.length; i += 1) {
      var pair = parts[i].trim().split("=");
      if (pair[0] === COOKIE) return pair[1] || "";
    }
    return "";
  }
  function writeCookie(value) {
    var secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = COOKIE + "=" + value + "; Path=/; SameSite=Lax; Max-Age=31536000" + secure;
  }
  var cookie = readCookie();
  var stored = "";
  try { stored = window.localStorage.getItem(KEY) || ""; } catch (err) { stored = ""; }
  var theme = allowed(cookie) ? cookie : (allowed(stored) ? stored : "system");
  document.documentElement.setAttribute("data-theme", theme);
  if (!allowed(cookie) && allowed(stored)) writeCookie(stored);
  try { window.localStorage.setItem(KEY, theme); } catch (err) { /* ignore */ }
})();
