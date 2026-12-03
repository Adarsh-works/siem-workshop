/* Shared UI behaviors: accessible password toggles, mobile sidebar, and native confirm dialogs */

document.addEventListener("DOMContentLoaded", () => {
  // Password visibility toggles
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isMasked = input.type === "password";
      input.type = isMasked ? "text" : "password";
      btn.setAttribute("aria-pressed", String(isMasked));
      btn.textContent = isMasked ? "Hide" : "Show";
      btn.setAttribute("aria-label", isMasked ? "Hide password" : "Show password");
    });
  });

  // Mobile sidebar drawer toggle
  const sidebar = document.getElementById("app-sidebar");
  const menuBtn = document.getElementById("mobile-sidebar-toggle");
  if (sidebar && menuBtn) {
    menuBtn.addEventListener("click", () => {
      const open = sidebar.classList.toggle("is-open");
      menuBtn.setAttribute("aria-expanded", String(open));
    });
  }

  // Native <dialog> destructive confirmation handler
  const confirmDialog = document.getElementById("confirm-delete-dialog");
  if (confirmDialog && typeof confirmDialog.showModal === "function") {
    const msgEl = document.getElementById("confirm-delete-message");
    const confirmForm = document.getElementById("confirm-delete-form");
    const cancelBtn = document.getElementById("confirm-delete-cancel");

    document.querySelectorAll("[data-confirm-action]").forEach((trigger) => {
      trigger.addEventListener("click", () => {
        const actionUrl = trigger.getAttribute("data-confirm-action");
        const message = trigger.getAttribute("data-confirm-message") || "Are you sure you want to delete this item?";
        if (confirmForm && actionUrl) {
          confirmForm.setAttribute("action", actionUrl);
        }
        if (msgEl) {
          msgEl.textContent = message;
        }
        confirmDialog.showModal();
      });
    });

    if (cancelBtn) {
      cancelBtn.addEventListener("click", () => {
        confirmDialog.close("cancel");
      });
    }
  }
});

function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute("content") : "";
}
