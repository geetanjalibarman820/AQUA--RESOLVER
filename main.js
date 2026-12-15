/* AquaResolver client-side UI helpers (theme toggle, demo login autofill, star rating) */

(function () {
  const root = document.documentElement;
  const savedTheme = localStorage.getItem("aquaresolver-theme") || "light";
  root.setAttribute("data-theme", savedTheme);

  function updateThemeButton(btn, theme) {
    if (!btn) return;
    btn.textContent = theme === "dark" ? "Light Mode" : "Dark Mode";
    btn.setAttribute("aria-label", theme === "dark" ? "Switch to light mode" : "Switch to dark mode");
  }

  document.addEventListener("DOMContentLoaded", function () {
    const toggleBtn = document.getElementById("theme-toggle");
    updateThemeButton(toggleBtn, root.getAttribute("data-theme"));

    if (toggleBtn) {
      toggleBtn.addEventListener("click", function () {
        const nextTheme = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
        root.setAttribute("data-theme", nextTheme);
        localStorage.setItem("aquaresolver-theme", nextTheme);
        updateThemeButton(toggleBtn, nextTheme);
      });
    }

    // One-click demo credential fill on the login page
    document.querySelectorAll("[data-demo-email]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const emailField = document.getElementById("login-email");
        const pwField = document.getElementById("login-password");
        if (emailField && pwField) {
          emailField.value = btn.getAttribute("data-demo-email");
          pwField.value = btn.getAttribute("data-demo-password");
          emailField.focus();
        }
      });
    });

    // Interactive 1-5 star rating selector on resolved complaints
    const ratingInput = document.getElementById("rating-value");
    const starButtons = document.querySelectorAll(".star-btn");
    if (ratingInput && starButtons.length > 0) {
      function paintStars(val) {
        starButtons.forEach(function (star) {
          const starVal = Number(star.getAttribute("data-rating"));
          star.classList.toggle("selected", starVal <= val);
        });
      }
      paintStars(Number(ratingInput.value || 5));
      starButtons.forEach(function (star) {
        star.addEventListener("click", function () {
          const val = Number(star.getAttribute("data-rating"));
          ratingInput.value = String(val);
          paintStars(val);
        });
      });
    }
  });
})();
