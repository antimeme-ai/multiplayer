"use strict";
(function () {
  if (typeof window === "undefined" || typeof document === "undefined" || typeof fetch !== "function") {
    return;
  }

  function isSafeHref(href) {
    if (typeof href !== "string") return false;
    var trimmed = href.trim();
    if (!trimmed) return false;
    return (trimmed.charAt(0) === "/" && trimmed.charAt(1) !== "/") || /^https:\/\//i.test(trimmed);
  }

  function setHiddenForSelector(selector, hidden) {
    var nodes = document.querySelectorAll(selector);
    for (var i = 0; i < nodes.length; i++) {
      nodes[i].hidden = hidden;
      if (nodes[i].style) {
        nodes[i].style.display = hidden ? "none" : "";
      }
    }
  }

  function applySignedOut() {
    var root = document.documentElement;
    if (root) {
      root.classList.remove("mp-signed-in");
      root.classList.add("mp-signed-out");
    }
    setHiddenForSelector('[data-auth-only="signed-out"]', false);
    setHiddenForSelector('[data-auth-only="signed-in"]', true);
  }

  function applySignedIn(handle, logoutCsrf) {
    var cleanHandle = String(handle || "").replace(/^@+/, "");
    if (!cleanHandle) {
      applySignedOut();
      return;
    }
    var atHandle = "@" + cleanHandle;

    var root = document.documentElement;
    if (root) {
      root.classList.add("mp-signed-in");
      root.classList.remove("mp-signed-out");
    }

    setHiddenForSelector('[data-auth-only="signed-out"]', true);
    setHiddenForSelector('[data-auth-only="signed-in"]', false);

    var handleNodes = document.querySelectorAll("[data-auth-handle]");
    for (var h = 0; h < handleNodes.length; h++) {
      handleNodes[h].textContent = atHandle;
    }

    var hrefNodes = document.querySelectorAll("[data-auth-href-signed-in]");
    for (var l = 0; l < hrefNodes.length; l++) {
      var el = hrefNodes[l];
      var targetHref = el.getAttribute("data-auth-href-signed-in");
      if (isSafeHref(targetHref)) {
        el.setAttribute("href", targetHref.trim());
      }
      if (el.hasAttribute("data-auth-text-signed-in")) {
        el.textContent = el.getAttribute("data-auth-text-signed-in") || "";
      }
    }

    var nav = document.querySelector("header.masthead nav");
    if (nav) {
      var cta = nav.querySelector('a.nav-cta[href="/login"]') || nav.querySelector("a.nav-cta");
      if (cta) {
        cta.setAttribute("href", "/account/");
        cta.textContent = atHandle;
        cta.classList.add("nav-handle");
      }
      if (logoutCsrf && !nav.querySelector("form.nav-logout-form")) {
        var form = document.createElement("form");
        form.method = "POST";
        form.action = "/account/logout";
        form.className = "nav-logout-form";

        var csrfInput = document.createElement("input");
        csrfInput.type = "hidden";
        csrfInput.name = "csrf";
        csrfInput.value = String(logoutCsrf);
        form.appendChild(csrfInput);

        var btn = document.createElement("button");
        btn.type = "submit";
        btn.className = "nav-signout";
        btn.textContent = "Sign out";
        form.appendChild(btn);

        nav.appendChild(form);
      }
    }

    var heroLinks = document.querySelectorAll('a.btn-primary[href="/login"]');
    for (var i = 0; i < heroLinks.length; i++) {
      var link = heroLinks[i];
      if (!link || link.closest('[data-auth-only="signed-out"]') || link.hasAttribute("data-auth-href-signed-in")) {
        continue;
      }
      link.setAttribute("href", "/account/");
      link.textContent = "Account (" + atHandle + ")";
    }
  }

  fetch("/account/me", {
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
    headers: { accept: "application/json" }
  })
    .then(function (resp) {
      if (!resp.ok) return null;
      return resp.json();
    })
    .then(function (data) {
      if (data && data.signed_in === true && typeof data.handle === "string" && data.handle) {
        applySignedIn(data.handle, typeof data.logout_csrf === "string" ? data.logout_csrf : "");
      } else {
        applySignedOut();
      }
    })
    .catch(function () {
      // Fail quietly when offline or blocked; static Sign In nav stays intact.
      applySignedOut();
    });
})();
