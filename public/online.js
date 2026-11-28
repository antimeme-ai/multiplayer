"use strict";
(function () {
  if (typeof window === "undefined" || typeof document === "undefined" || typeof fetch !== "function") {
    return;
  }

  var badges = document.querySelectorAll("[data-online-counter]");
  if (!badges || badges.length === 0) return;

  var POLL_MS = 15000;
  var STATS_URL = "https://api.multiplayer.tech/v1/stats";
  var FALLBACK_URL = "/account/online";
  var inFlight = false;

  function formatLabel(online) {
    var count = typeof online === "number" && isFinite(online) && online >= 0 ? Math.floor(online) : 0;
    var text = count === 1 ? "1 person online" : count.toLocaleString("en-US") + " people online";
    return { count: count, text: text };
  }

  function renderCount(online) {
    var fmt = formatLabel(online);
    for (var i = 0; i < badges.length; i++) {
      var badge = badges[i];
      if (!badge) continue;
      var label = badge.querySelector("[data-online-text], [data-online-label]") || badge;
      label.textContent = fmt.text;
      badge.classList.remove("online-pill-error");
      badge.classList.toggle("online-pill-active", fmt.count > 0);
      badge.hidden = false;
    }
  }

  function renderUnavailable() {
    for (var i = 0; i < badges.length; i++) {
      var badge = badges[i];
      if (!badge) continue;
      var label = badge.querySelector("[data-online-text], [data-online-label]") || badge;
      label.textContent = "Online count unavailable";
      badge.classList.remove("online-pill-active");
      badge.classList.add("online-pill-error");
      badge.hidden = false;
    }
  }

  function fetchStats(url) {
    return fetch(url, {
      method: "GET",
      credentials: "omit",
      headers: { accept: "application/json" }
    }).then(function (resp) {
      if (!resp.ok) throw new Error("http_" + resp.status);
      var ct = (resp.headers.get("content-type") || "").toLowerCase();
      if (ct.indexOf("application/json") === -1) throw new Error("non_json");
      return resp.json();
    });
  }

  function poll() {
    if (inFlight || document.visibilityState === "hidden") return;
    inFlight = true;
    fetchStats(STATS_URL)
      .catch(function () {
        return fetchStats(FALLBACK_URL);
      })
      .then(function (data) {
        if (data && data.ok === true && typeof data.online === "number" && isFinite(data.online)) {
          renderCount(data.online);
        } else {
          renderUnavailable();
        }
      })
      .catch(function () {
        renderUnavailable();
      })
      .finally(function () {
        inFlight = false;
      });
  }

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") {
      poll();
    }
  });

  poll();
  window.setInterval(poll, POLL_MS);
})();
