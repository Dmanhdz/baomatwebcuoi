// Frontend login handler that talks to the backend /login (or /login-secure) endpoint.
// This file is moved under public/ so it is served as a static asset by Express.

const LOGIN_ENDPOINT = "/login"; // change to "/login-secure" when testing the secure version

// Global variable to store countdown interval
let countdownInterval = null;

/**
 * Start countdown timer and update UI
 */
function startCountdown(seconds, errorElement) {
  // Clear any existing countdown
  if (countdownInterval) {
    clearInterval(countdownInterval);
    countdownInterval = null;
  }

  let remaining = seconds;

  // Update immediately
  updateCountdownDisplay(remaining, errorElement);

  // Update every second
  countdownInterval = setInterval(() => {
    remaining--;
    if (remaining <= 0) {
      clearInterval(countdownInterval);
      countdownInterval = null;
      errorElement.textContent = "Hết thời gian chặn, bạn có thể thử lại.";
      errorElement.style.color = "#28a745"; // Green color for "unblocked" message
    } else {
      updateCountdownDisplay(remaining, errorElement);
    }
  }, 1000);
}

/**
 * Update countdown display in error element
 */
function updateCountdownDisplay(seconds, errorElement) {
  errorElement.textContent = `Bạn bị chặn tạm thời. Vui lòng thử lại sau: ${seconds}s...`;
  errorElement.style.color = "#dc3545"; // Red color for blocked message
}

document.addEventListener("DOMContentLoaded", () => {
  const loginOverlay = document.getElementById("loginOverlay");
  const loginForm = document.getElementById("loginForm");
  const loginError = document.getElementById("loginError");
  const appContainer = document.getElementById("appContainer");

  if (!loginForm) return;

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    
    // Clear any existing countdown
    if (countdownInterval) {
      clearInterval(countdownInterval);
      countdownInterval = null;
    }
    
    loginError.textContent = "";

    const username = document.getElementById("usernameInput").value;
    const password = document.getElementById("passwordInput").value;

    try {
      const res = await fetch(LOGIN_ENDPOINT, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ username, password }),
      });

      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        // Handle 429 (Too Many Requests) with countdown timer
        if (res.status === 429 && data.blockedFor) {
          const blockedFor = Math.ceil(data.blockedFor); // Ensure integer seconds
          startCountdown(blockedFor, loginError);
        } else {
          // Other errors (401, etc.)
          loginError.textContent =
            data.message || "Đăng nhập thất bại. Vui lòng thử lại.";
          loginError.style.color = "#dc3545";
        }
        return;
      }

      // Success: hide overlay and show the app
      if (countdownInterval) {
        clearInterval(countdownInterval);
        countdownInterval = null;
      }
      loginOverlay.style.display = "none";
      appContainer.style.display = "flex";
    } catch (err) {
      console.error("Login error", err);
      loginError.textContent = "Lỗi kết nối tới máy chủ.";
      loginError.style.color = "#dc3545";
    }
  });
});


