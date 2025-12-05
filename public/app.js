const LOGIN_ENDPOINT = "/login";
let countdownInterval = null;

function startCountdown(seconds, reason, errorElement) {
  if (countdownInterval) {
    clearInterval(countdownInterval);
    countdownInterval = null;
  }

  let remaining = seconds;
  // Hiển thị ngay lập tức
  errorElement.innerHTML = `<strong>${reason}</strong><br>Vui lòng thử lại sau: ${remaining}s...`;
  errorElement.style.color = "#dc3545"; // Đỏ

  countdownInterval = setInterval(() => {
    remaining--;
    if (remaining <= 0) {
      clearInterval(countdownInterval);
      countdownInterval = null;
      errorElement.textContent = "Hết thời gian chặn, bạn có thể thử lại.";
      errorElement.style.color = "#28a745"; // Xanh
    } else {
      errorElement.innerHTML = `<strong>${reason}</strong><br>Vui lòng thử lại sau: ${remaining}s...`;
    }
  }, 1000);
}

document.addEventListener("DOMContentLoaded", () => {
  const loginOverlay = document.getElementById("loginOverlay");
  const loginForm = document.getElementById("loginForm");
  const loginError = document.getElementById("loginError");
  const appContainer = document.getElementById("appContainer");

  if (!loginForm) return;

  loginForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (countdownInterval) return; // Đang đếm ngược thì không cho submit

    loginError.textContent = "Đang xử lý...";
    loginError.style.color = "#666";

    const username = document.getElementById("usernameInput").value;
    const password = document.getElementById("passwordInput").value;

    try {
      const res = await fetch(LOGIN_ENDPOINT, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });

      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        if (res.status === 429 && data.blockedFor) {
          // Bị chặn: Hiển thị đếm ngược + Lý do
          startCountdown(data.blockedFor, data.reason || data.message, loginError);
        } else {
          // Lỗi thường (sai pass)
          loginError.textContent = data.message || "Đăng nhập thất bại.";
          loginError.style.color = "#dc3545";
        }
        return;
      }

      // Thành công
      if (countdownInterval) clearInterval(countdownInterval);
      loginOverlay.style.display = "none";
      appContainer.style.display = "flex";

    } catch (err) {
      console.error("Lỗi:", err);
      loginError.textContent = "Lỗi kết nối tới server.";
    }
  });
});