require("dotenv").config();
const express    = require("express");
const http       = require("http");
const https      = require("https");
const { Server } = require("socket.io");
const cors       = require("cors");
const bcrypt     = require("bcryptjs");
const jwt        = require("jsonwebtoken");
const multer     = require("multer");
const path       = require("path");
const fs         = require("fs");
const crypto     = require("crypto");
const helmet     = require("helmet");
const rateLimit  = require("express-rate-limit");
const db         = require("./database");

/* ══════════════════════════════════════
   CONFIG  (from .env or safe defaults)
══════════════════════════════════════ */
const PORT       = process.env.PORT       || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "CHANGE_THIS_IN_PRODUCTION_32CHARS!!";
const ENC_KEY    = process.env.ENC_KEY    || "0123456789abcdef0123456789abcdef"; // 32 chars
const ENC_IV_LEN = 16;

/* ══════════════════════════════════════
   ENCRYPTION HELPERS (AES-256-CBC)
══════════════════════════════════════ */
function encrypt(text) {
  if (!text) return text;
  const iv  = crypto.randomBytes(ENC_IV_LEN);
  const key = Buffer.from(ENC_KEY, "utf8").slice(0, 32);
  const cipher = crypto.createCipheriv("aes-256-cbc", key, iv);
  const enc = Buffer.concat([cipher.update(String(text), "utf8"), cipher.final()]);
  return iv.toString("hex") + ":" + enc.toString("hex");
}

function decrypt(text) {
  if (!text || !text.includes(":")) return text;
  try {
    const [ivHex, encHex] = text.split(":");
    const key    = Buffer.from(ENC_KEY, "utf8").slice(0, 32);
    const iv     = Buffer.from(ivHex, "hex");
    const enc    = Buffer.from(encHex, "hex");
    const decipher = crypto.createDecipheriv("aes-256-cbc", key, iv);
    return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8");
  } catch { return text; }
}

function decryptMsg(m) {
  return {
    ...m,
    message:  decrypt(m.message),
    file_name: m.file_name ? decrypt(m.file_name) : m.file_name,
  };
}

/* ══════════════════════════════════════
   APP SETUP
══════════════════════════════════════ */
const app    = express();
const server = http.createServer(app);
const io     = new Server(server, {
  cors: { origin: process.env.ALLOWED_ORIGIN || "*", methods: ["GET","POST"] }
});

// Security headers
app.use(helmet({
  contentSecurityPolicy: false, // disabled so socket.io CDN works; enable in prod with proper config
}));

// Rate limiting
const limiter = rateLimit({ windowMs: 15*60*1000, max: 300, message: { error: "طلبات كتير جداً، انتظر شوية" } });
const authLimiter = rateLimit({ windowMs: 15*60*1000, max: 20, message: { error: "محاولات كتير، انتظر 15 دقيقة" } });
app.use(limiter);

// Upload dirs
["uploads/avatars","uploads/files"].forEach(d => {
  if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true });
});

app.use(cors({ origin: process.env.ALLOWED_ORIGIN || "*" }));
app.use(express.json({ limit: "10mb" }));
app.use(express.static("public"));
app.use("/uploads", express.static("uploads"));

/* ── Multer avatars ── */
const avatarStorage = multer.diskStorage({
  destination: "uploads/avatars",
  filename: (_, file, cb) => cb(null, crypto.randomBytes(16).toString("hex") + path.extname(file.originalname))
});
const uploadAvatar = multer({
  storage: avatarStorage, limits: { fileSize: 5*1024*1024 },
  fileFilter: (_, f, cb) => cb(null, /^image\//.test(f.mimetype))
});

/* ── Multer chat files ── */
const fileStorage = multer.diskStorage({
  destination: "uploads/files",
  filename: (_, file, cb) => cb(null, crypto.randomBytes(16).toString("hex") + path.extname(file.originalname))
});
const uploadFile = multer({ storage: fileStorage, limits: { fileSize: 20*1024*1024 } });

/* ── Auth middleware ── */
function auth(req, res, next) {
  const token = req.headers["authorization"]?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "غير مصرح" });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: "جلسة منتهية، سجل دخول من جديد" }); }
}

/* ══════════════════════════════════════
   AUTH ROUTES
══════════════════════════════════════ */
app.post("/register", authLimiter, async (req, res) => {
  const { username, phone, password } = req.body;
  if (!username || !phone || !password)
    return res.status(400).json({ error: "كل الحقول مطلوبة" });
  if (password.length < 6)
    return res.status(400).json({ error: "كلمة المرور لازم تكون 6 أحرف على الأقل" });
  const phoneClean = phone.replace(/\s/g, "");
  if (!/^[0-9+]{10,15}$/.test(phoneClean))
    return res.status(400).json({ error: "رقم الموبايل غير صحيح" });

  const hashed      = await bcrypt.hash(password, 12);
  const encPhone    = encrypt(phoneClean);

  db.run("INSERT INTO users (username, phone, password) VALUES (?,?,?)",
    [username.trim(), encPhone, hashed],
    function(err) {
      if (err) {
        if (err.message.includes("UNIQUE")) {
          if (err.message.includes("username")) return res.status(409).json({ error: "الاسم ده موجود بالفعل" });
          return res.status(409).json({ error: "رقم الموبايل مسجل بالفعل" });
        }
        return res.status(500).json({ error: "حصل خطأ" });
      }
      const token = jwt.sign({ id: this.lastID, username: username.trim() }, JWT_SECRET, { expiresIn: "7d" });
      res.json({ token, username: username.trim() });
    }
  );
});

app.post("/login", authLimiter, async (req, res) => {
  const { query, password } = req.body;
  if (!query || !password) return res.status(400).json({ error: "ادخل البيانات" });

  // Fetch all users and decrypt phones to find match (for phone login)
  db.all("SELECT * FROM users WHERE username=?", [query.trim()], async (err, byName) => {
    if (err) return res.status(500).json({ error: "خطأ" });

    let user = byName[0];

    // If not found by username, search by decrypted phone
    if (!user) {
      db.all("SELECT * FROM users", [], async (err2, all) => {
        if (err2) return res.status(500).json({ error: "خطأ" });
        user = all.find(u => {
          try { return decrypt(u.phone) === query.trim(); } catch { return false; }
        });
        if (!user) return res.status(404).json({ error: "المستخدم مش موجود" });
        await doLogin(user, password, res);
      });
      return;
    }
    await doLogin(user, password, res);
  });
});

async function doLogin(user, password, res) {
  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.status(401).json({ error: "كلمة المرور غلط" });
  const token = jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: "7d" });
  res.json({ token, username: user.username, avatar: user.avatar, bio: user.bio });
}

/* ══════════════════════════════════════
   PROFILE
══════════════════════════════════════ */
app.get("/profile/:username", auth, (req, res) => {
  db.get("SELECT id, username, avatar, bio FROM users WHERE username=?",
    [req.params.username], (err, row) => {
      if (err || !row) return res.status(404).json({ error: "مش موجود" });
      res.json(row);
    });
});

app.put("/profile", auth, (req, res) => {
  const bio = (req.body.bio || "").slice(0, 120);
  db.run("UPDATE users SET bio=? WHERE username=?", [bio, req.user.username], err => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ ok: true });
  });
});

app.post("/upload-avatar", auth, uploadAvatar.single("avatar"), (req, res) => {
  if (!req.file) return res.status(400).json({ error: "مفيش صورة" });
  const url = "/uploads/avatars/" + req.file.filename;
  db.run("UPDATE users SET avatar=? WHERE username=?", [url, req.user.username], err => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ url });
  });
});

/* ══════════════════════════════════════
   SEARCH + BLOCK
══════════════════════════════════════ */
app.get("/search", auth, (req, res) => {
  const q  = (req.query.q || "").trim().toLowerCase();
  const me = req.user.username;
  if (!q) return res.json([]);

  db.all(
    `SELECT u.id, u.username, u.avatar,
            (SELECT 1 FROM blocks WHERE blocker=? AND blocked=u.username) as i_blocked
     FROM users u WHERE u.username != ? LIMIT 100`,
    [me, me],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      // Filter: match username OR decrypted phone
      const filtered = rows.filter(r => {
        if (r.username.toLowerCase().includes(q)) return true;
        try {
          const phone = decrypt(r.phone || "");
          return phone.includes(q);
        } catch { return false; }
      }).slice(0, 20);
      res.json(filtered);
    }
  );
});

app.post("/block", auth, (req, res) => {
  db.run("INSERT OR IGNORE INTO blocks (blocker,blocked) VALUES (?,?)", [req.user.username, req.body.target], err => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ blocked: true });
  });
});

app.post("/unblock", auth, (req, res) => {
  db.run("DELETE FROM blocks WHERE blocker=? AND blocked=?", [req.user.username, req.body.target], err => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ blocked: false });
  });
});

app.get("/block-status/:target", auth, (req, res) => {
  const me = req.user.username;
  db.get("SELECT 1 v FROM blocks WHERE blocker=? AND blocked=?", [me, req.params.target], (_, r1) => {
    db.get("SELECT 1 v FROM blocks WHERE blocker=? AND blocked=?", [req.params.target, me], (_, r2) => {
      res.json({ i_blocked: !!r1, blocked_me: !!r2 });
    });
  });
});

/* ══════════════════════════════════════
   CONVERSATIONS
══════════════════════════════════════ */
app.get("/my-conversations", auth, (req, res) => {
  const me = req.user.username;
  db.all(
    `SELECT c.id, c.user1, c.user2,
            m.message AS lastMsg, m.time AS lastTime,
            m.sender AS lastSender, m.type AS lastType,
            u.avatar AS partnerAvatar
     FROM conversations c
     LEFT JOIN messages m ON m.id = (
       SELECT id FROM messages WHERE conversation_id=c.id AND deleted_for_all=0 ORDER BY id DESC LIMIT 1
     )
     LEFT JOIN users u ON u.username = CASE WHEN c.user1=? THEN c.user2 ELSE c.user1 END
     WHERE c.user1=? OR c.user2=?
     ORDER BY COALESCE(m.id, c.id) DESC`,
    [me, me, me],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(rows.map(r => {
        let preview = "";
        if (r.lastType==="image") preview = "📷 صورة";
        else if (r.lastType==="file") preview = "📎 مستند";
        else preview = r.lastMsg ? decrypt(r.lastMsg) : "";
        return {
          id: r.id,
          partner: r.user1===me ? r.user2 : r.user1,
          partnerAvatar: r.partnerAvatar,
          lastMsg:    preview,
          lastTime:   r.lastTime||"",
          lastSender: r.lastSender||""
        };
      }));
    }
  );
});

app.post("/conversation", auth, (req, res) => {
  const { user2 } = req.body;
  const user1 = req.user.username;
  if (!user2) return res.status(400).json({ error: "user2 مطلوب" });
  const [a, b] = [user1, user2].sort();
  db.get("SELECT * FROM conversations WHERE user1=? AND user2=?", [a,b], (err, row) => {
    if (err) return res.status(500).json({ error: err.message });
    if (row) return res.json(row);
    db.run("INSERT INTO conversations (user1,user2) VALUES (?,?)", [a,b], function(e2) {
      if (e2) return res.status(500).json({ error: e2.message });
      res.json({ id: this.lastID, user1: a, user2: b });
    });
  });
});

/* ══════════════════════════════════════
   MESSAGES
══════════════════════════════════════ */
app.get("/messages/:id", auth, (req, res) => {
  const me = req.user.username;
  db.all(
    `SELECT m.* FROM messages m
     WHERE m.conversation_id=? AND m.deleted_for_all=0
       AND m.id NOT IN (SELECT msg_id FROM deleted_messages WHERE user=?)
     ORDER BY m.id ASC`,
    [req.params.id, me],
    (err, rows) => {
      if (err) return res.status(500).json({ error: err.message });
      res.json(rows.map(decryptMsg));
    }
  );
});

app.delete("/message/:id/for-me", auth, (req, res) => {
  db.run("INSERT OR IGNORE INTO deleted_messages (user,msg_id) VALUES (?,?)",
    [req.user.username, req.params.id], err => {
      if (err) return res.status(500).json({ error: err.message });
      res.json({ ok: true });
    });
});

app.delete("/message/:id/for-all", auth, (req, res) => {
  db.get("SELECT * FROM messages WHERE id=?", [req.params.id], (err, msg) => {
    if (!msg) return res.status(404).json({ error: "مش موجود" });
    if (msg.sender !== req.user.username) return res.status(403).json({ error: "مش رسالتك" });
    db.run("UPDATE messages SET deleted_for_all=1, message=? WHERE id=?",
      [encrypt("تم حذف هذه الرسالة"), req.params.id], err2 => {
        if (err2) return res.status(500).json({ error: err2.message });
        io.to(String(msg.conversation_id)).emit("message_deleted", { id: Number(req.params.id), forAll: true });
        res.json({ ok: true });
      });
  });
});

app.delete("/account", auth, (req, res) => {
  const me = req.user.username;
  db.run("DELETE FROM users WHERE username=?", [me], err => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ ok: true });
  });
});

/* ══════════════════════════════════════
   FILE UPLOAD
══════════════════════════════════════ */
app.post("/upload-file", auth, uploadFile.single("file"), (req, res) => {
  if (!req.file) return res.status(400).json({ error: "مفيش ملف" });
  res.json({
    url:      "/uploads/files/" + req.file.filename,
    name:     req.file.originalname,
    size:     (req.file.size/1024).toFixed(1) + " KB",
    mimetype: req.file.mimetype
  });
});

/* ══════════════════════════════════════
   HEALTH CHECK (for hosting platforms)
══════════════════════════════════════ */
app.get("/health", (_, res) => res.json({ status: "ok", time: new Date() }));

/* ══════════════════════════════════════
   SOCKET.IO
══════════════════════════════════════ */
const onlineUsers = {};

io.on("connection", socket => {
  socket.on("user_online", username => {
    onlineUsers[username] = socket.id;
    socket.username = username;
    io.emit("online_users", Object.keys(onlineUsers));
  });

  socket.on("join_room", roomId => socket.join(String(roomId)));

  socket.on("send_message", data => {
    const { conversation_id, sender, message, time, receiver, type, file_url, file_name, file_size } = data;
    const encMsg      = encrypt(message);
    const encFileName = file_name ? encrypt(file_name) : null;

    db.run(
      "INSERT INTO messages (conversation_id,sender,message,time,status,type,file_url,file_name,file_size) VALUES (?,?,?,?,'sent',?,?,?,?)",
      [conversation_id, sender, encMsg, time, type||"text", file_url||null, encFileName, file_size||null],
      function(err) {
        if (err) return console.error(err);
        const fullMsg = { ...data, id: this.lastID, status: "sent" };
        io.to(String(conversation_id)).emit("receive_message", fullMsg);

        if (receiver && onlineUsers[receiver]) {
          const notifText = type==="image"?"📷 صورة" : type==="file"?"📎 ملف" : message;
          io.to(onlineUsers[receiver]).emit("new_notification", { from: sender, message: notifText, conversation_id });
        }

        const msgId = this.lastID;
        setTimeout(() => {
          db.run("UPDATE messages SET status='delivered' WHERE id=?", [msgId]);
          io.to(String(conversation_id)).emit("message_status", { id: msgId, status: "delivered" });
        }, 800);
      }
    );
  });

  socket.on("typing", data => socket.to(String(data.conversation_id)).emit("typing", data));

  socket.on("disconnect", () => {
    if (socket.username) {
      delete onlineUsers[socket.username];
      io.emit("online_users", Object.keys(onlineUsers));
    }
  });
});

/* ══════════════════════════════════════
   START
══════════════════════════════════════ */
server.listen(PORT, () => console.log(`🚀 Server → http://localhost:${PORT}`));
