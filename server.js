const express = require('express');
const rateLimit = require('express-rate-limit');

const app = express();

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// ========== CONFIG (PURE MIDDLEWARE) ==========
// Không dùng database thật, lưu tạm trong bộ nhớ RAM
const store = {
  ipAttempts: {},   // Đếm số lần sai trong phiên hiện tại
  ipBlocked: {},    // Thời điểm hết hạn block (timestamp)
  violationLevel: {} // Cấp độ vi phạm: 0 (nhẹ), 1 (vừa), 2 (nặng)
};

// Cấu hình thời gian
const WINDOW_MS = 60 * 1000; // Reset đếm sai sau 1 phút nếu không bị block

// Hàm lấy IP
function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) return forwarded.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

// Middleware: Kiểm tra Block trước khi xử lý
function bruteForceMiddleware(req, res, next) {
  const ip = getClientIp(req);
  const now = Date.now();

  // 1. Kiểm tra xem IP có đang bị khóa không
  if (store.ipBlocked[ip] && store.ipBlocked[ip] > now) {
    const remainingSeconds = Math.ceil((store.ipBlocked[ip] - now) / 1000);
    
    // Lấy lý do chặn dựa trên cấp độ vi phạm hiện tại
    let reason = "Cảnh cáo: Thao tác quá nhanh";
    if (store.violationLevel[ip] >= 2) reason = "Khóa tạm thời: IP bị hạn chế truy cập";
    else if (store.violationLevel[ip] === 1) reason = "Báo động: Phát hiện hành vi dò mật khẩu";

    return res.status(429).json({
      message: reason,
      reason: reason,
      blockedFor: remainingSeconds
    });
  }

  // Nếu hết thời gian khóa, xóa trạng thái block
  if (store.ipBlocked[ip] && store.ipBlocked[ip] <= now) {
    delete store.ipBlocked[ip];
  }

  req.clientIp = ip;
  next();
}

// Rate limiter phụ cho API (Lớp bảo vệ bổ sung)
const apiLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 20, // Cho phép 20 request/phút
  message: { message: "Quá nhiều yêu cầu từ IP này." }
});

const DEMO_USER = { username: 'admin', password: '123456' };

// Xử lý đăng nhập
app.post('/login', apiLimiter, bruteForceMiddleware, (req, res) => {
  const { username, password } = req.body;
  const ip = req.clientIp;
  const now = Date.now();

  // 1. Kiểm tra đúng/sai
  if (username === DEMO_USER.username && password === DEMO_USER.password) {
    // Đăng nhập thành công -> Reset toàn bộ vi phạm của IP này
    delete store.ipAttempts[ip];
    delete store.ipBlocked[ip];
    delete store.violationLevel[ip];
    return res.json({ message: 'Đăng nhập thành công!', authenticated: true });
  }

  // 2. Xử lý khi SAI mật khẩu
  if (!store.ipAttempts[ip]) store.ipAttempts[ip] = 0;
  store.ipAttempts[ip]++;

  // Logic Progressive Lockout (Khóa tăng dần)
  // Ngưỡng kích hoạt là 3 lần sai
  if (store.ipAttempts[ip] >= 3) {
    // Khởi tạo cấp độ nếu chưa có
    if (typeof store.violationLevel[ip] === 'undefined') {
      store.violationLevel[ip] = 0;
    } else {
      // Nếu vừa mới bị phạt xong mà lại sai tiếp -> Tăng cấp độ
      store.violationLevel[ip]++;
    }

    let blockDuration = 10; // Mặc định 10s (Level 0)
    let reason = "Cảnh cáo: Sai quá 3 lần. Chờ 10s.";

    if (store.violationLevel[ip] === 1) {
      blockDuration = 30;
      reason = "Báo động: Tiếp tục sai. Chờ 30s.";
    } else if (store.violationLevel[ip] >= 2) {
      blockDuration = 60;
      reason = "Trừng phạt: Ngoan cố dò mật khẩu. Chờ 60s.";
    }

    // Thiết lập thời gian mở khóa
    store.ipBlocked[ip] = now + (blockDuration * 1000);
    
    // Reset bộ đếm sai để bắt đầu chu trình mới sau khi hết block
    store.ipAttempts[ip] = 0; 

    return res.status(429).json({
      message: reason,
      reason: reason,
      blockedFor: blockDuration
    });
  }

  // Chưa đến ngưỡng bị khóa
  res.status(401).json({
    message: `Sai thông tin (${store.ipAttempts[ip]}/3 lần thử).`,
    attempts: store.ipAttempts[ip]
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server chạy tại http://localhost:${PORT}`));