// server.js - integrate brute-force protection for your existing web app
const express = require('express');
const fs = require('fs');
const path = require('path');
const rateLimit = require('express-rate-limit');
const winston = require('winston');

const app = express();

// Accept JSON and form submissions (some frontends use fetch, some use form POST)
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Serve static files from the public directory (index.html, about.html, styles.css, app.js)
// Using a relative path keeps it simple for the Dockerized setup.
app.use(express.static('public'));

// ========== LOGGING (WINSTON) FOR FAIL2BAN ==========
const logsDir = path.join(__dirname, 'logs');
if (!fs.existsSync(logsDir)) {
  fs.mkdirSync(logsDir, { recursive: true });
}

// Logger that writes a clean, Fail2ban-friendly line for failed logins.
// [FIXED] Sử dụng timezone Asia/Ho_Chi_Minh để đồng bộ với Fail2ban
// Example line:
// [2023-10-27T10:00:00] - Failed login: admin from IP: 192.168.1.5
const failedLoginLogger = winston.createLogger({
  level: 'info',
  format: winston.format.combine(
    // [FIXED] Custom format để dùng local time thay vì UTC
    winston.format.printf(({ message }) => {
      const timestamp = getLocalTime();
      return `[${timestamp}] - ${message}`;
    })
  ),
  transports: [
    new winston.transports.File({
      filename: path.join(logsDir, 'failed.log'),
    }),
  ],
});

// ========== CONFIG ==========
// [DEMO] Layer 1: Soft Ban (Cảnh cáo) - Application Layer Protection
// Sliding window brute-force protection: attempts reset after falling outside ATTEMPT_WINDOW_MS
const MAX_ATTEMPTS_PER_IP = 3;           // [DEMO] Ngưỡng kích hoạt Soft Ban: 3 lần sai → chặn 10s
const MAX_ATTEMPTS_PER_USER = 3;         // [DEMO] Ngưỡng kích hoạt Soft Ban: 3 lần sai → chặn 10s
const BLOCK_TIME_MS = 10 * 1000;         // [DEMO] Thời gian Soft Ban: 10 giây (đủ ngắn để demo không chờ lâu)
const ATTEMPT_WINDOW_MS = 120 * 1000;    // [DEMO] Cửa sổ nhớ lỗi: 2 phút (phải đủ dài để Fail2ban gom đủ 5 log cho Hard Ban)

// In-memory store for demo. For production use Redis (persist + multi-instance)
// Structure:
//   store.ipAttempts = { "<ip>": [timestamp1, timestamp2, ...], "<ip>": [...] }
//   store.userAttempts = { "<user>": [timestamp1, timestamp2, ...], ... }
//   store.ipBlocked = { "<ip>": blockedUntil_ms, ... }
//   store.userBlocked = { "<user>": blockedUntil_ms, ... }
const store = {
  ipAttempts: {},
  userAttempts: {},
  ipBlocked: {},
  userBlocked: {}
};

/**
 * Get client IP (handles x-forwarded-for from reverse proxy)
 * Priority: x-forwarded-for (reverse proxy) > req.ip > req.socket.remoteAddress
 * Normalize IPv6 loopback (::1 or ::ffff:127.0.0.1) to 127.0.0.1 for readability
 */
/**
 * Get local time in Asia/Ho_Chi_Minh timezone
 * Returns format: YYYY-MM-DDTHH:mm:ss (ISO-like but local time)
 * [FIXED] Đồng bộ múi giờ với Fail2ban để log khớp nhau
 */
function getLocalTime() {
  return new Date().toLocaleString('sv-SE', { timeZone: 'Asia/Ho_Chi_Minh' }).replace(' ', 'T');
}

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  let ip;
  
  if (forwarded) {
    // x-forwarded-for có thể chứa nhiều IP: "clientIP, proxy1, proxy2"
    // lấy IP đầu tiên (client thực tế)
    ip = forwarded.split(',')[0].trim();
  } else if (req.ip) {
    ip = req.ip;
  } else if (req.socket && req.socket.remoteAddress) {
    ip = req.socket.remoteAddress;
  } else {
    ip = 'unknown';
  }
  
  // Normalize IPv6 local/mapped addresses to IPv4 for demo clarity
  // ::1 → 127.0.0.1 (IPv6 loopback)
  // ::ffff:127.0.0.1 → 127.0.0.1 (IPv4-mapped IPv6)
  if (ip === '::1') return '127.0.0.1';
  if (ip.startsWith('::ffff:')) return ip.replace('::ffff:', '');
  
  return ip;
}

function appendLog(line) {
  try {
    const file = path.join(logsDir, 'failed.log');
    fs.appendFileSync(file, line, { encoding: 'utf8' });
  } catch (err) {
    console.error('Failed to write failed.log:', err && err.message);
  }
}

/**
 * Check if IP is currently blocked
 */
function isIpBlocked(ip, now) {
  const blockedUntil = store.ipBlocked[ip];
  return blockedUntil && blockedUntil > now;
}

/**
 * Check if user is currently blocked
 */
function isUserBlocked(user, now) {
  const blockedUntil = store.userBlocked[user];
  return blockedUntil && blockedUntil > now;
}

/**
 * Get remaining seconds for IP block and auto-reset if expired
 */
function getIpBlockedSecsRemaining(ip, now) {
  const blockedUntil = store.ipBlocked[ip];
  if (!blockedUntil) return 0;
  
  const remaining = blockedUntil - now;
  if (remaining <= 0) {
    // Block expired: auto-reset attempts and remove block
    delete store.ipBlocked[ip];
    store.ipAttempts[ip] = [];
    return 0;
  }
  
  return Math.ceil(remaining / 1000);
}

/**
 * Get remaining seconds for user block and auto-reset if expired
 */
function getUserBlockedSecsRemaining(user, now) {
  const blockedUntil = store.userBlocked[user];
  if (!blockedUntil) return 0;
  
  const remaining = blockedUntil - now;
  if (remaining <= 0) {
    // Block expired: auto-reset attempts and remove block
    delete store.userBlocked[user];
    store.userAttempts[user] = [];
    return 0;
  }
  
  return Math.ceil(remaining / 1000);
}

/**
 * Add attempt for IP (sliding window: remove old timestamps outside window)
 */
function recordIpAttempt(ip, now) {
  if (!store.ipAttempts[ip]) store.ipAttempts[ip] = [];
  // Remove timestamps outside sliding window
  store.ipAttempts[ip] = store.ipAttempts[ip].filter(ts => now - ts <= ATTEMPT_WINDOW_MS);
  // Add new attempt
  store.ipAttempts[ip].push(now);
  return store.ipAttempts[ip].length;
}

/**
 * Add attempt for username (sliding window)
 */
function recordUserAttempt(user, now) {
  if (!store.userAttempts[user]) store.userAttempts[user] = [];
  // Remove timestamps outside sliding window
  store.userAttempts[user] = store.userAttempts[user].filter(ts => now - ts <= ATTEMPT_WINDOW_MS);
  // Add new attempt
  store.userAttempts[user].push(now);
  return store.userAttempts[user].length;
}

/**
 * Get current attempt count for IP (within sliding window)
 */
function getIpAttemptCount(ip, now) {
  if (!store.ipAttempts[ip]) return 0;
  const filtered = store.ipAttempts[ip].filter(ts => now - ts <= ATTEMPT_WINDOW_MS);
  return filtered.length;
}

/**
 * Get current attempt count for user (within sliding window)
 */
function getUserAttemptCount(user, now) {
  if (!store.userAttempts[user]) return 0;
  const filtered = store.userAttempts[user].filter(ts => now - ts <= ATTEMPT_WINDOW_MS);
  return filtered.length;
}

// Middleware chống brute-force
function bruteForceMiddleware(req, res, next) {
  const ip = getClientIp(req);
  const now = Date.now();

  req.brute = { ip, now };
  next();
}

// Application-layer rate limiter for the "secure" login endpoint.
// Blocks after 5 requests per IP within 1 minute.
const secureLoginLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    message: 'Quá nhiều yêu cầu đăng nhập từ IP này, hãy thử lại sau 1 phút.',
    reason: 'rate_limited',
  },
});

// Demo credentials: your existing front-end shows a login overlay — keep same demo user
const DEMO_USER = { username: 'admin', password: '123456' };

// Shared login handler used by both /login and /login-secure routes
function handleLogin(req, res) {
  const username = (req.body && req.body.username) || '';
  const password = (req.body && req.body.password) || '';
  const { ip, now } = req.brute;

  // ============ AUTHENTICATION CHECK ============
  const ok = username === DEMO_USER.username && password === DEMO_USER.password;

  // ============ CHECK BLOCKING ============
  // Check if IP is blocked (after auth check to still record attempts)
  const ipCurrentlyBlocked = isIpBlocked(ip, now);
  if (ipCurrentlyBlocked && !ok) {
    // IP is blocked AND authentication failed - record attempt and return block message
    const blockedSecsIp = getIpBlockedSecsRemaining(ip, now);
    
    // Still record attempt even if blocked (to detect Fail2ban threshold)
    const ipAttemptCount = recordIpAttempt(ip, now);
    appendLog(`[${getLocalTime()}] FAILED ip=${ip} user=${username} ipAttempts=${ipAttemptCount} (IP already blocked)\n`); // [FIXED] Dùng local time
    failedLoginLogger.info(`Failed login: ${username} from IP: ${ip}`);
    
    // [FIXED] Detect when reaching Fail2ban threshold (5 failed attempts) - Visual feedback for demo
    if (ipAttemptCount === 5) {
      console.log("\x1b[31m[FAIL2BAN TRIGGERED] IP is being banned for 20s at Network Layer!\x1b[0m");
    }
    
    appendLog(`[${getLocalTime()}] BLOCKED_IP ip=${ip} user=${username} remainingSecs=${blockedSecsIp}\n`); // [FIXED] Dùng local time
    return res.status(429).json({
      message: `IP bị khóa tạm thời.`,
      reason: 'ip_blocked',
      blockedFor: blockedSecsIp,
    });
  }
  
  // If IP is blocked but authentication succeeded, allow login and reset (fall through to success handler)

  // Check if username is blocked
  if (isUserBlocked(username, now)) {
    const blockedSecsUser = getUserBlockedSecsRemaining(username, now);
    appendLog(`[${getLocalTime()}] BLOCKED_USER ip=${ip} user=${username} remainingSecs=${blockedSecsUser}\n`); // [FIXED] Dùng local time
    return res.status(429).json({
      message: `Tài khoản bị khóa tạm thời.`,
      reason: 'user_blocked',
      blockedFor: blockedSecsUser,
    });
  }

  if (!ok) {
    // Record attempt for both IP and username (sliding window)
    const ipAttemptCount = recordIpAttempt(ip, now);
    const userAttemptCount = recordUserAttempt(username, now);

    const ipTriesLeft = Math.max(0, MAX_ATTEMPTS_PER_IP - ipAttemptCount);
    const userTriesLeft = Math.max(0, MAX_ATTEMPTS_PER_USER - userAttemptCount);

    // Log failed attempt (structured format for analysis)
    appendLog(`[${getLocalTime()}] FAILED ip=${ip} user=${username} ipAttempts=${ipAttemptCount} userAttempts=${userAttemptCount}\n`); // [FIXED] Dùng local time
    // Also log in Fail2ban-friendly format via Winston
    // Example: [2023-10-27T10:00:00] - Failed login: admin from IP: 192.168.1.5
    failedLoginLogger.info(`Failed login: ${username} from IP: ${ip}`);

    // [FIXED] Detect when reaching Fail2ban threshold (5 failed attempts) - Visual feedback for demo
    if (ipAttemptCount === 5) {
      console.log("\x1b[31m[FAIL2BAN TRIGGERED] IP is being banned for 20s at Network Layer!\x1b[0m");
    }

    // Check if IP should be blocked after this attempt
    if (ipAttemptCount >= MAX_ATTEMPTS_PER_IP) {
      store.ipBlocked[ip] = now + BLOCK_TIME_MS;
      appendLog(`[${getLocalTime()}] BLOCK_IP ip=${ip} user=${username} duration=${BLOCK_TIME_MS/1000}s\n`); // [FIXED] Dùng local time
      return res.status(429).json({
        message: `IP quá nhiều lần sai. IP bị khóa.`,
        reason: 'ip_exceeded',
        attempts: ipAttemptCount,
        blockedFor: BLOCK_TIME_MS / 1000,
      });
    }

    // Check if username should be blocked after this attempt
    if (userAttemptCount >= MAX_ATTEMPTS_PER_USER) {
      store.userBlocked[username] = now + BLOCK_TIME_MS;
      appendLog(`[${getLocalTime()}] BLOCK_USER ip=${ip} user=${username} duration=${BLOCK_TIME_MS/1000}s\n`); // [FIXED] Dùng local time
      return res.status(429).json({
        message: `Tài khoản quá nhiều lần sai. Tài khoản bị khóa.`,
        reason: 'user_exceeded',
        attempts: userAttemptCount,
        blockedFor: BLOCK_TIME_MS / 1000,
      });
    }

    // Still have retries
    return res.status(401).json({
      message: `Sai tài khoản/mật khẩu.`,
      ipAttempts: ipAttemptCount,
      ipTriesLeft: ipTriesLeft,
      userAttempts: userAttemptCount,
      userTriesLeft: userTriesLeft,
    });
  }

  // ============ SUCCESS ============
  // Reset attempts for both IP and username
  store.ipAttempts[ip] = [];
  store.userAttempts[username] = [];
  delete store.ipBlocked[ip];
  delete store.userBlocked[username];

  // Log successful login
  appendLog(`[${getLocalTime()}] SUCCESS ip=${ip} user=${username}\n`); // [FIXED] Dùng local time

  return res.json({ message: 'Đăng nhập thành công!', authenticated: true });
}

// Login route (original) using in-memory brute-force protection
app.post('/login', bruteForceMiddleware, handleLogin);

// Secure login route with additional application-layer rate limiting
app.post('/login-secure', secureLoginLimiter, bruteForceMiddleware, handleLogin);

// Status endpoint for demo (shows in-memory store)
app.get('/_status', (req, res) => {
  const ip = getClientIp(req);
  const now = Date.now();
  res.json({
    now: getLocalTime(), // [FIXED] Dùng local time
    clientIp: ip,
    store: {
      ipAttempts: store.ipAttempts,
      userAttempts: store.userAttempts,
      ipBlocked: Object.keys(store.ipBlocked).reduce((acc, k) => {
        const remaining = Math.ceil((store.ipBlocked[k] - now) / 1000);
        acc[k] = remaining > 0 ? `${remaining}s remaining` : 'expired';
        return acc;
      }, {}),
      userBlocked: Object.keys(store.userBlocked).reduce((acc, k) => {
        const remaining = Math.ceil((store.userBlocked[k] - now) / 1000);
        acc[k] = remaining > 0 ? `${remaining}s remaining` : 'expired';
        return acc;
      }, {}),
    }
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server chạy: http://localhost:${PORT}`));
