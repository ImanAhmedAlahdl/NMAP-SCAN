/* Dark / Light theme toggle. Dark is the default. The choice is remembered. */
(function () {
  var KEY = "nmap-theme";
  var root = document.documentElement;

  function saved() {
    try { return localStorage.getItem(KEY) === "light" ? "light" : "dark"; }
    catch (e) { return "dark"; }
  }
  function save(t) {
    try { localStorage.setItem(KEY, t); } catch (e) { /* ignore */ }
  }

  // Apply immediately (script is in <head>) so there is no flash of the wrong theme.
  root.setAttribute("data-theme", saved());

  function init() {
    var btn = document.createElement("button");
    btn.type = "button";
    btn.className = "theme-toggle nav-link";

    function render() {
      var light = root.getAttribute("data-theme") === "light";
      btn.textContent = light ? "\u263E Dark" : "\u2600 Light";
      btn.setAttribute("aria-label", light ? "Switch to dark mode" : "Switch to light mode");
    }

    btn.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "light" ? "dark" : "light";
      root.setAttribute("data-theme", next);
      save(next);
      render();
    });

    render();
    var nav = document.querySelector(".topnav");
    if (nav) {
      nav.appendChild(btn);
    } else {
      btn.classList.add("floating");   // login/setup pages without a top bar
      document.body.appendChild(btn);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
