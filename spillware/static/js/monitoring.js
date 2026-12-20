/* Live monitoring polling for File Owner & Admin Monitoring screens */
(function () {
  "use strict";

  var feedBody = document.getElementById("live-events-tbody");
  var statusBadge = document.getElementById("live-monitor-badge");
  if (!feedBody) return;

  var pollTimer = null;

  function escapeHtml(text) {
    var div = document.createElement("div");
    div.textContent = text == null ? "" : String(text);
    return div.innerHTML;
  }

  async function refreshStatus() {
    try {
      var resp = await fetch("/api/monitoring/status", { headers: { Accept: "application/json" } });
      if (!resp.ok) return;
      var data = await resp.json();

      if (statusBadge && typeof data.active === "boolean") {
        statusBadge.textContent = data.active ? "ACTIVE (WATCHDOG RUNNING)" : "STOPPED";
        statusBadge.className = "sw-badge " + (data.active ? "sw-badge-active" : "sw-badge-stopped");
        var startBtn = document.querySelector("[data-watch-start]");
        var stopBtn = document.querySelector("[data-watch-stop]");
        if (startBtn) startBtn.disabled = data.active;
        if (stopBtn) stopBtn.disabled = !data.active;
      }

      if (Array.isArray(data.recent_events)) {
        if (data.recent_events.length === 0) {
          feedBody.innerHTML = '<tr><td colspan="6" class="text-secondary">No real monitoring events captured yet.</td></tr>';
          return;
        }
        feedBody.innerHTML = data.recent_events
          .map(function (ev) {
            var lbl = escapeHtml(ev.honesty_label || "Observed");
            var cls = "sw-badge-" + lbl.toLowerCase();
            var sha = ev.sha256_after ? escapeHtml(ev.sha256_after.slice(0, 14)) + "..." : "—";
            var pathTxt = escapeHtml(ev.file_path) + (ev.dest_path ? " &rarr; " + escapeHtml(ev.dest_path) : "");
            return (
              "<tr>" +
              '<td class="mono">' + escapeHtml((ev.wall_timestamp || "").slice(0, 19)) + "</td>" +
              "<td><strong>" + escapeHtml(ev.event_type) + "</strong></td>" +
              '<td class="mono">' + pathTxt + "</td>" +
              '<td class="mono">' + sha + "</td>" +
              '<td class="small">' + escapeHtml(ev.details || "") + "</td>" +
              '<td><span class="sw-badge ' + cls + '">' + lbl + "</span></td>" +
              "</tr>"
            );
          })
          .join("");
      }
    } catch (_err) {
      // Non-fatal background poll error
    }
  }

  pollTimer = window.setInterval(function () {
    if (document.hidden) return;
    refreshStatus();
  }, 5000);
  window.addEventListener("beforeunload", function () {
    if (pollTimer) window.clearInterval(pollTimer);
  });
})();
