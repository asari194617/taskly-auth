(function () {
  var root = document.documentElement;
  var dark = window.matchMedia?.("(prefers-color-scheme: dark)");
  function syncTheme() {
    root.dataset.theme = dark?.matches ? "dark" : "light";
  }
  syncTheme();
  dark?.addEventListener?.("change", syncTheme);

  function syncLanguage() {
    var preferred = navigator.languages?.length ? navigator.languages : [navigator.language || "ja"];
    for (var language of preferred) {
      var base = language.toLowerCase().split("-")[0];
      if (base === "ja" || base === "en") {
        root.lang = base;
        return;
      }
    }
    root.lang = "en";
  }
  syncLanguage();
  window.addEventListener("languagechange", syncLanguage);

  if (root.lang === "en") {
    document.addEventListener("DOMContentLoaded", function () {
      document.querySelectorAll("[data-i18n-en]").forEach(function (element) {
        element.textContent = element.getAttribute("data-i18n-en");
      });
    }, { once: true });
    var titles = {
      "/login": "Email address",
      "/password": "Password",
      "/mail-code": "Email code",
      "/mfa": "Two-factor authentication",
      "/logout": "Log out",
      "/profile": "Account",
      "/security": "Authentication settings",
      "/passkeys": "Passkeys",
      "/login-history": "Login history"
    };
    var page = location.pathname.replace(/\.html$/, "");
    if (titles[page]) {
      document.addEventListener("DOMContentLoaded", function () {
        if (document.title.includes("Taskly 認証")) document.title = titles[page] + " | Taskly Auth";
      }, { once: true });
    }
  }
})();
