/* Public verification lookup script */
document.addEventListener("DOMContentLoaded", () => {
  const form = document.getElementById("verify-form");
  const input = document.getElementById("verify-id-input");

  if (form && input) {
    form.addEventListener("submit", (e) => {
      const cleaned = input.value.trim().toUpperCase();
      if (!cleaned) {
        e.preventDefault();
        input.focus();
        return;
      }
      e.preventDefault();
      window.location.href = `/verify/${encodeURIComponent(cleaned)}`;
    });
  }
});
