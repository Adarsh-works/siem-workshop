/* Admin Dashboard Log Generation Engine Controls */

document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("log-generator-form");
  if (!form) return;

  const startBtn = document.getElementById("gen-start-btn");
  const stopBtn = document.getElementById("gen-stop-btn");
  const statusBadge = document.getElementById("gen-status-badge");
  const statusDetail = document.getElementById("gen-status-detail");
  const feedbackEl = document.getElementById("gen-feedback");

  let pollTimer = null;

  function updateStatusUI(st) {
    if (!st) return;
    const running = Boolean(st.running);
    if (statusBadge) {
      statusBadge.textContent = running ? "RUNNING" : "IDLE";
      statusBadge.className = running ? "sev-badge sev-SUCCESS" : "sev-badge sev-INFO";
    }
    if (statusDetail) {
      statusDetail.textContent = running
        ? `${st.events_generated || 0} / ${st.target_events || 0} events (${st.category}, ${st.mode}, ${st.rate}/s)`
        : `Last run emitted ${st.events_generated || 0} events`;
    }
    if (startBtn) startBtn.disabled = running;
    if (stopBtn) stopBtn.disabled = !running;

    if (running && !pollTimer) {
      pollTimer = setInterval(pollStatus, 1500);
    } else if (!running && pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
      if (typeof window.refreshSiemDashboard === "function") {
        window.refreshSiemDashboard();
      }
    }
  }

  async function pollStatus() {
    try {
      const resp = await fetch("/api/generator/status");
      if (!resp.ok) return;
      const st = await resp.json();
      updateStatusUI(st);
      if (st.running && typeof window.refreshSiemDashboard === "function") {
        window.refreshSiemDashboard();
      }
    } catch (_err) {
      // Ignore transient poll errors
    }
  }

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (feedbackEl) feedbackEl.textContent = "";

    const payload = {
      category: document.getElementById("gen-category")?.value || "all",
      mode: document.getElementById("gen-mode")?.value || "mixed",
      rate: Number(document.getElementById("gen-rate")?.value || 10),
      duration: Number(document.getElementById("gen-duration")?.value || 15),
      suspicious_ratio: Number(document.getElementById("gen-ratio")?.value || 0.25),
      source_ips: document.getElementById("gen-ips")?.value || "",
      usernames: document.getElementById("gen-users")?.value || "",
      severity: document.getElementById("gen-severity")?.value || "",
    };

    try {
      const resp = await fetch("/api/generator/start", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRFToken": getCsrfToken(),
        },
        body: JSON.stringify(payload),
      });
      const data = await resp.json();
      if (feedbackEl) {
        feedbackEl.textContent = data.message || data.error || "Request processed.";
      }
      if (data.status) updateStatusUI(data.status);
    } catch (_err) {
      if (feedbackEl) feedbackEl.textContent = "Failed to reach generator API.";
    }
  });

  if (stopBtn) {
    stopBtn.addEventListener("click", async () => {
      try {
        const resp = await fetch("/api/generator/stop", {
          method: "POST",
          headers: { "X-CSRFToken": getCsrfToken() },
        });
        const data = await resp.json();
        if (feedbackEl) feedbackEl.textContent = "Generator stopped.";
        if (data.status) updateStatusUI(data.status);
      } catch (_err) {
        if (feedbackEl) feedbackEl.textContent = "Failed to stop generator.";
      }
    });
  }

  pollStatus();
});
