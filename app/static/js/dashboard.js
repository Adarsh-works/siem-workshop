/* Admin Dashboard Charts and Live Metrics Refresh */

document.addEventListener("DOMContentLoaded", () => {
  const initialScript = document.getElementById("dashboard-initial-data");
  if (!initialScript || typeof Chart === "undefined") return;

  let stats = JSON.parse(initialScript.textContent || "{}");

  Chart.defaults.color = "#9ca3af";
  Chart.defaults.borderColor = "rgba(37, 50, 72, 0.7)";

  const catCanvas = document.getElementById("categoryChart");
  const sevCanvas = document.getElementById("severityChart");
  const timeCanvas = document.getElementById("timelineChart");

  let categoryChart = null;
  let severityChart = null;
  let timelineChart = null;

  if (catCanvas) {
    categoryChart = new Chart(catCanvas, {
      type: "doughnut",
      data: {
        labels: Object.keys(stats.category_counts || {}),
        datasets: [
          {
            data: Object.values(stats.category_counts || {}),
            backgroundColor: ["#38bdf8", "#22c55e", "#f43f5e", "#a855f7", "#eab308", "#fb923c"],
            borderWidth: 1,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "bottom" } },
      },
    });
  }

  if (sevCanvas) {
    severityChart = new Chart(sevCanvas, {
      type: "bar",
      data: {
        labels: ["INFO", "WARNING", "ERROR", "CRITICAL"],
        datasets: [
          {
            label: "Events",
            data: [
              stats.severity_counts?.INFO || 0,
              stats.severity_counts?.WARNING || 0,
              stats.severity_counts?.ERROR || 0,
              stats.severity_counts?.CRITICAL || 0,
            ],
            backgroundColor: ["#3b82f6", "#f59e0b", "#ef4444", "#f43f5e"],
            borderRadius: 4,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true } },
      },
    });
  }

  if (timeCanvas) {
    timelineChart = new Chart(timeCanvas, {
      type: "line",
      data: {
        labels: stats.timeline?.labels || [],
        datasets: [
          {
            label: "Events / Minute",
            data: stats.timeline?.values || [],
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.18)",
            fill: true,
            tension: 0.2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: { y: { beginAtZero: true } },
      },
    });
  }

  function renderDashboardUpdate(data) {
    if (!data || !data.kpis) return;
    const kpis = data.kpis;
    const map = {
      "kpi-total-users": kpis.total_users,
      "kpi-active-users": kpis.active_users,
      "kpi-successful-logins": kpis.successful_logins,
      "kpi-failed-logins": kpis.failed_logins,
      "kpi-total-events": kpis.total_events,
      "kpi-http-errors": kpis.http_errors,
      "kpi-db-operations": kpis.db_operations,
      "kpi-security-alerts": kpis.security_alerts,
    };
    Object.entries(map).forEach(([id, val]) => {
      const el = document.getElementById(id);
      if (el && val !== undefined) el.textContent = String(val);
    });

    if (categoryChart && data.category_counts) {
      categoryChart.data.labels = Object.keys(data.category_counts);
      categoryChart.data.datasets[0].data = Object.values(data.category_counts);
      categoryChart.update("none");
    }

    if (severityChart && data.severity_counts) {
      severityChart.data.datasets[0].data = [
        data.severity_counts.INFO || 0,
        data.severity_counts.WARNING || 0,
        data.severity_counts.ERROR || 0,
        data.severity_counts.CRITICAL || 0,
      ];
      severityChart.update("none");
    }

    if (timelineChart && data.timeline) {
      timelineChart.data.labels = data.timeline.labels || [];
      timelineChart.data.datasets[0].data = data.timeline.values || [];
      timelineChart.update("none");
    }
  }

  window.refreshSiemDashboard = async function () {
    try {
      const resp = await fetch("/api/dashboard/metrics", { headers: { Accept: "application/json" } });
      if (!resp.ok) return;
      const data = await resp.json();
      renderDashboardUpdate(data);
    } catch (_err) {
      // Non-fatal UI refresh failure
    }
  };

  const refreshBtn = document.getElementById("refresh-dashboard-btn");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => window.refreshSiemDashboard());
  }
});
