/* SPILLWARE core UI interactions, GSAP transitions, password toggles, and CSRF API */
(function () {
  "use strict";

  var prefersReducedMotion =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Mobile sidebar drawer toggle
  var toggleBtn = document.getElementById("sw-mobile-nav-toggle");
  var sidebar = document.getElementById("sw-sidebar");
  if (toggleBtn && sidebar) {
    toggleBtn.addEventListener("click", function () {
      sidebar.classList.toggle("open");
    });
  }

  // Password visibility toggles across auth forms
  document.querySelectorAll("[data-toggle-password]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var inputId = btn.getAttribute("data-toggle-password");
      var input = document.getElementById(inputId);
      if (!input) return;
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.textContent = show ? "HIDE" : "SHOW";
    });
  });

  // Click-to-copy compact SHA-256 pills
  document.querySelectorAll(".sw-sha-pill[data-full-hash]").forEach(function (pill) {
    pill.addEventListener("click", function () {
      var full = pill.getAttribute("data-full-hash");
      if (!full || !navigator.clipboard) return;
      var orig = pill.textContent;
      navigator.clipboard.writeText(full).then(function () {
        pill.textContent = "Copied SHA-256";
        window.setTimeout(function () { pill.textContent = orig; }, 1400);
      }).catch(function () {});
    });
  });

  // Form submit loading feedback
  document.querySelectorAll("form[data-loading-text]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (e.defaultPrevented) return;
      var btn = form.querySelector('button[type="submit"]');
      if (btn && !btn.disabled) {
        btn.dataset.originalText = btn.textContent;
        btn.textContent = form.dataset.loadingText || "Processing...";
        btn.disabled = true;
      }
    });
  });

  // Subtle GSAP entrance transitions (honors reduced-motion)
  if (!prefersReducedMotion && typeof window.gsap !== "undefined") {
    var panels = document.querySelectorAll(".sw-animate-in");
    if (panels.length > 0) {
      window.gsap.from(panels, {
        opacity: 0,
        y: 12,
        duration: 0.38,
        stagger: 0.05,
        ease: "power2.out",
        clearProps: "transform,opacity"
      });
    }
  }

  window.SpillwareAPI = {
    getCsrfToken: function () {
      var meta = document.querySelector('meta[name="csrf-token"]');
      return meta ? meta.getAttribute("content") : "";
    },
    postJson: async function (url, body) {
      var resp = await fetch(url, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": this.getCsrfToken()
        },
        body: JSON.stringify(body || {})
      });
      if (!resp.ok) {
        throw new Error("Request failed (" + resp.status + ")");
      }
      return resp.json();
    }
  };

  // Real-time small alert toasts for File Owners when files/folders are edited, deleted, moved, or copied
  var toastStack = document.getElementById("sw-toast-stack");
  if (toastStack && toastStack.dataset.ownerLiveAlerts === "1") {
    var alertCountEl = document.getElementById("sw-owner-alert-count");
    var alertCount = 0;

    function pushOwnerToast(title, body, badgeClass) {
      var card = document.createElement("div");
      card.className = "sw-toast-card";
      card.innerHTML =
        '<div class="d-flex justify-content-between align-items-center mb-1">' +
        '<span class="sw-badge ' + badgeClass + '">' + title + "</span>" +
        '<button type="button" class="btn-close btn-close-white-custom" style="font-size:10px;" aria-label="Dismiss"></button>' +
        "</div>" +
        '<div class="small" style="color:var(--sw-text);">' + body + "</div>" +
        '<a href="/owner/investigation" class="small d-inline-block mt-1">Inspect in LeakPath &rarr;</a>';
      card.querySelector(".btn-close").addEventListener("click", function () { card.remove(); });
      toastStack.appendChild(card);
      window.setTimeout(function () { if (card.parentElement) card.remove(); }, 7500);
    }

    async function pollOwnerAlerts() {
      try {
        var r = await fetch("/api/monitoring/status", { headers: { Accept: "application/json" } });
        if (!r.ok) return;
        var d = await r.json();
        var latestEv = Number(d.latest_event_id || 0);
        var latestCt = Number(d.latest_copytrace_id || 0);
        var latestTm = Number(d.latest_time_anomaly_id || 0);
        var prevEv = sessionStorage.getItem("sw_last_ev_id");
        var prevCt = sessionStorage.getItem("sw_last_ct_id");
        var prevTm = sessionStorage.getItem("sw_last_tm_id");

        if (prevEv === null) {
          sessionStorage.setItem("sw_last_ev_id", String(latestEv));
          var initialNonBaseline = (d.recent_events || []).filter(function (ev) {
            return ev.event_type !== "baseline";
          });
          alertCount = initialNonBaseline.length;
          if (alertCountEl && alertCount > 0) {
            alertCountEl.textContent = String(alertCount);
          }
        } else if (latestEv > Number(prevEv)) {
          var newEvents = (d.recent_events || []).filter(function (ev) {
            return ev.id > Number(prevEv) && ev.event_type !== "baseline";
          });
          newEvents.slice(0, 3).forEach(function (ev) {
            var name = (ev.file_path || "").split(/[\\/]/).pop();
            var cls = ev.event_type === "deleted" ? "sw-badge-error" : ev.event_type === "modified" ? "sw-badge-possible" : "sw-badge-correlated";
            var msg = document.createElement("span");
            msg.textContent = ev.event_type.toUpperCase() + ": " + name;
            pushOwnerToast("FILE ALERT", msg.textContent, cls);
            alertCount += 1;
          });
          sessionStorage.setItem("sw_last_ev_id", String(latestEv));
        }

        if (prevCt === null) {
          sessionStorage.setItem("sw_last_ct_id", String(latestCt));
        } else if (latestCt > Number(prevCt)) {
          var newCts = (d.recent_copytrace || []).filter(function (ct) { return ct.id > Number(prevCt); });
          newCts.slice(0, 2).forEach(function (ct) {
            var srcName = (ct.source_file_path || "").split(/[\\/]/).pop();
            var span = document.createElement("span");
            span.textContent = "USB CopyTrace: " + srcName + " -> " + (ct.dest_file_path || "USB");
            pushOwnerToast("COPYTRACE", span.textContent, "sw-badge-confirmed");
            alertCount += 1;
          });
          sessionStorage.setItem("sw_last_ct_id", String(latestCt));
        }

        if (prevTm === null) {
          sessionStorage.setItem("sw_last_tm_id", String(latestTm));
        } else if (latestTm > Number(prevTm)) {
          var newTms = (d.recent_time_anomalies || []).filter(function (tm) { return tm.id > Number(prevTm); });
          newTms.slice(0, 2).forEach(function (tm) {
            pushOwnerToast("CLOCK CHANGE ALERT", tm.explanation || "Suspicious Windows clock change detected.", "sw-badge-error");
            alertCount += 1;
          });
          sessionStorage.setItem("sw_last_tm_id", String(latestTm));
        }

        if (alertCountEl && alertCount > 0) {
          alertCountEl.textContent = String(alertCount);
        }
      } catch (_e) {
        // Ignore transient poll errors
      }
    }

    pollOwnerAlerts();
    var alertTimer = window.setInterval(function () {
      if (document.hidden) return;
      pollOwnerAlerts();
    }, 6000);
    window.addEventListener("beforeunload", function () { window.clearInterval(alertTimer); });
  }
})();
