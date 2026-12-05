require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === "production";
const GEMINI_API_KEY = process.env.GEMINI_API_KEY || "";
const GEMINI_MODEL = process.env.GEMINI_MODEL || "gemini-3.5-flash-lite";
const JWT_SECRET = process.env.JWT_SECRET || (IS_PROD ? "" : "local-development-secret-change-before-deploying");
const MAX_UPLOAD_MB = Math.max(1, Math.min(14, Number(process.env.MAX_UPLOAD_MB || 14)));
const MAX_DAILY_AI_REQUESTS = Math.max(1, Number(process.env.MAX_DAILY_AI_REQUESTS || 25));
const MAX_GLOBAL_DAILY_AI_REQUESTS = Math.max(1, Number(process.env.MAX_GLOBAL_DAILY_AI_REQUESTS || 250));
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "").trim().toLowerCase();

if (!JWT_SECRET || (IS_PROD && JWT_SECRET.length < 32)) {
  throw new Error("Set JWT_SECRET to a random secret of at least 32 characters.");
}

const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const dbPath = process.env.DB_PATH || path.join(dataDir, "ahmed-ai.sqlite");
const db = new Database(dbPath);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',
  plan TEXT NOT NULL DEFAULT 'free',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS chats (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  title TEXT NOT NULL DEFAULT 'New chat',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER NOT NULL,
  user_id INTEGER NOT NULL,
  role TEXT NOT NULL CHECK(role IN ('user','assistant')),
  content TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(chat_id) REFERENCES chats(id) ON DELETE CASCADE,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS user_files (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  filename TEXT NOT NULL,
  gemini_pdf BLOB,
  bytes INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS ai_usage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_chats_user ON chats(user_id, updated_at);
CREATE INDEX IF NOT EXISTS idx_messages_chat ON messages(chat_id, id);
CREATE INDEX IF NOT EXISTS idx_files_user ON user_files(user_id, id);
CREATE INDEX IF NOT EXISTS idx_usage_user_date ON ai_usage(user_id, created_at);
`);

const userFileColumns = db.prepare("PRAGMA table_info(user_files)").all().map(column => column.name);
if (userFileColumns.includes("openai_file_id")) {
  const pdfColumn = userFileColumns.includes("file_data") ? "file_data" : "NULL";
  db.exec(`
    ALTER TABLE user_files RENAME TO user_files_legacy;
    CREATE TABLE user_files (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      filename TEXT NOT NULL,
      gemini_pdf BLOB,
      bytes INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    );
    INSERT INTO user_files(id,user_id,filename,gemini_pdf,bytes,created_at)
      SELECT id,user_id,filename,${pdfColumn},bytes,created_at FROM user_files_legacy;
    DROP TABLE user_files_legacy;
    CREATE INDEX IF NOT EXISTS idx_files_user ON user_files(user_id, id);
  `);
} else if (!userFileColumns.includes("gemini_pdf")) {
  db.exec("ALTER TABLE user_files ADD COLUMN gemini_pdf BLOB");
}

app.disable("x-powered-by");
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "https://cdn.jsdelivr.net"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "https://cdn.jsdelivr.net", "data:"],
      imgSrc: ["'self'", "data:", "blob:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: IS_PROD ? [] : null
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public"), { etag: true, maxAge: IS_PROD ? "1h" : 0 }));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: "draft-7", legacyHeaders: false });
const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 90, standardHeaders: "draft-7", legacyHeaders: false });
app.use("/api", apiLimiter);

function sendError(res, status, message) {
  return res.status(status).json({ error: message });
}
function signToken(user) {
  return jwt.sign({ sub: String(user.id), role: user.role }, JWT_SECRET, { expiresIn: "7d" });
}
function publicUser(user) {
  return { id: user.id, name: user.name, email: user.email, role: user.role, plan: user.plan, createdAt: user.created_at };
}
function authRequired(req, res, next) {
  const token = req.cookiesToken || (req.headers.authorization || "").replace(/^Bearer\s+/i, "") || "";
  if (!token) return sendError(res, 401, "سجّل الدخول أولاً.");
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = db.prepare("SELECT id,name,email,role,plan,created_at FROM users WHERE id=?").get(Number(payload.sub));
    if (!user) return sendError(res, 401, "الحساب غير موجود.");
    req.user = user;
    next();
  } catch {
    return sendError(res, 401, "انتهت الجلسة. سجّل الدخول مرة أخرى.");
  }
}

// Cookie parser kept intentionally small; the token is HttpOnly and never exposed to browser JS.
app.use((req, _res, next) => {
  const raw = req.headers.cookie || "";
  const item = raw.split(";").map(x => x.trim()).find(x => x.startsWith("ahmed_session="));
  req.cookiesToken = item ? decodeURIComponent(item.slice("ahmed_session=".length)) : "";
  next();
});
function setSession(res, user) {
  const token = signToken(user);
  res.cookie("ahmed_session", token, {
    httpOnly: true,
    secure: IS_PROD,
    sameSite: "lax",
    path: "/",
    maxAge: 7 * 24 * 60 * 60 * 1000
  });
}
function clearSession(res) {
  res.clearCookie("ahmed_session", { httpOnly: true, secure: IS_PROD, sameSite: "lax", path: "/" });
}
function requireAdmin(req, res, next) {
  if (req.user.role !== "admin") return sendError(res, 403, "ليس لديك صلاحية الإدارة.");
  next();
}
function requireGemini(res) {
  if (!GEMINI_API_KEY) {
    sendError(res, 503, "لم يتم إعداد GEMINI_API_KEY على الخادم بعد.");
    return false;
  }
  return true;
}
function checkDailyUsage(userId) {
  const since = "datetime('now','start of day')";
  const userCount = db.prepare(`SELECT COUNT(*) AS count FROM ai_usage WHERE user_id=? AND created_at >= ${since}`).get(userId).count;
  if (userCount >= MAX_DAILY_AI_REQUESTS) return false;
  const platformCount = db.prepare(`SELECT COUNT(*) AS count FROM ai_usage WHERE created_at >= ${since}`).get().count;
  return platformCount < MAX_GLOBAL_DAILY_AI_REQUESTS;
}
function recordUsage(userId) {
  db.prepare("INSERT INTO ai_usage(user_id) VALUES(?)").run(userId);
}
function extractGeminiText(data) {
  const parts = data?.candidates?.[0]?.content?.parts || [];
  return parts.map(part => typeof part.text === "string" ? part.text : "").filter(Boolean).join("\\n").trim();
}

async function geminiResponse({ contents, instructions, maxOutputTokens = 1400, responseSchema = null }) {
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(GEMINI_MODEL)}:generateContent`;
  const response = await fetch(endpoint, {
    method: "POST",
    headers: {
      "x-goog-api-key": GEMINI_API_KEY,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: instructions }] },
      contents,
      generationConfig: {
        maxOutputTokens,
        temperature: responseSchema ? 0.2 : 0.45,
        ...(responseSchema ? { responseMimeType: "application/json", responseJsonSchema: responseSchema } : {})
      }
    })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message = data?.error?.message || `Gemini request failed (${response.status}).`;
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  const output = extractGeminiText(data);
  if (!output) {
    const reason = data?.candidates?.[0]?.finishReason;
    throw new Error(reason ? `لم يصل رد نصي من Gemini (finish reason: ${reason}).` : "لم يصل رد نصي من الخدمة.");
  }
  return output;
}

function apiError(res, error) {
  console.error("Gemini API error:", error.message);
  if (error.status === 400 || error.status === 404) return sendError(res, 502, "تعذر تنفيذ الطلب. تحقق من اسم موديل Gemini وصحة الملف المرسل.");
  if (error.status === 401 || error.status === 403) return sendError(res, 502, "مفتاح Gemini غير صالح أو لا يملك صلاحية الوصول. راجع GEMINI_API_KEY.");
  if (error.status === 429) return sendError(res, 429, "وصلت خدمة Gemini إلى حد الطلبات أو الحصة المتاحة. حاول لاحقاً.");
  if (error.status === 503 || error.status === 504) return sendError(res, 503, "خدمة Gemini مشغولة حالياً. حاول بعد قليل.");
  return sendError(res, 502, "تعذر إكمال الطلب حالياً. حاول مرة أخرى بعد قليل.");
}
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_MB * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const ext = path.extname(file.originalname || "").toLowerCase();
    if (ext !== ".pdf" || !["application/pdf", "application/x-pdf", "application/octet-stream"].includes(file.mimetype)) return cb(new Error("يسمح بملفات PDF فقط."));
    cb(null, true);
  }
});

// Authentication
app.post("/api/auth/register", authLimiter, async (req, res) => {
  const name = String(req.body?.name || "").trim().slice(0, 70);
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  if (name.length < 2) return sendError(res, 400, "اكتب اسماً صحيحاً.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 190) return sendError(res, 400, "البريد الإلكتروني غير صحيح.");
  if (password.length < 8 || password.length > 128) return sendError(res, 400, "كلمة المرور يجب أن تكون 8 أحرف على الأقل.");
  try {
    const hash = await bcrypt.hash(password, 12);
    const role = ADMIN_EMAIL && email === ADMIN_EMAIL ? "admin" : "user";
    const result = db.prepare("INSERT INTO users(name,email,password_hash,role) VALUES(?,?,?,?)").run(name, email, hash, role);
    const user = db.prepare("SELECT id,name,email,role,plan,created_at FROM users WHERE id=?").get(result.lastInsertRowid);
    setSession(res, user);
    res.json({ user: publicUser(user) });
  } catch (error) {
    if (String(error.message).includes("UNIQUE")) return sendError(res, 409, "هذا البريد مسجل بالفعل.");
    return sendError(res, 500, "تعذر إنشاء الحساب.");
  }
});
app.post("/api/auth/login", authLimiter, async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const user = db.prepare("SELECT id,name,email,password_hash,role,plan,created_at FROM users WHERE email=?").get(email);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) return sendError(res, 401, "البريد أو كلمة المرور غير صحيحة.");
  setSession(res, user);
  res.json({ user: publicUser(user) });
});
app.post("/api/auth/logout", (_req, res) => { clearSession(res); res.json({ ok: true }); });
app.get("/api/me", authRequired, (req, res) => res.json({ user: publicUser(req.user) }));

// Dashboard and chat history
app.get("/api/dashboard", authRequired, (req, res) => {
  const userId = req.user.id;
  const chats = db.prepare("SELECT id,title,created_at,updated_at FROM chats WHERE user_id=? ORDER BY updated_at DESC LIMIT 30").all(userId);
  const files = db.prepare("SELECT id,filename,bytes,created_at FROM user_files WHERE user_id=? ORDER BY id DESC LIMIT 30").all(userId);
  const messageCount = db.prepare("SELECT COUNT(*) AS count FROM messages WHERE user_id=?").get(userId).count;
  const usage = db.prepare("SELECT COUNT(*) AS count FROM ai_usage WHERE user_id=? AND created_at >= datetime('now','start of day')").get(userId).count;
  res.json({ chats, files, stats: { messageCount, usage, dailyLimit: MAX_DAILY_AI_REQUESTS } });
});
app.post("/api/chats", authRequired, (req, res) => {
  const title = String(req.body?.title || "محادثة جديدة").trim().slice(0, 90) || "محادثة جديدة";
  const result = db.prepare("INSERT INTO chats(user_id,title) VALUES(?,?)").run(req.user.id, title);
  res.json({ chat: db.prepare("SELECT id,title,created_at,updated_at FROM chats WHERE id=?").get(result.lastInsertRowid) });
});
app.get("/api/chats/:id", authRequired, (req, res) => {
  const chatId = Number(req.params.id);
  const chat = db.prepare("SELECT id,title,created_at,updated_at FROM chats WHERE id=? AND user_id=?").get(chatId, req.user.id);
  if (!chat) return sendError(res, 404, "المحادثة غير موجودة.");
  const messages = db.prepare("SELECT id,role,content,created_at FROM messages WHERE chat_id=? ORDER BY id ASC LIMIT 100").all(chatId);
  res.json({ chat, messages });
});
app.delete("/api/chats/:id", authRequired, (req, res) => {
  const result = db.prepare("DELETE FROM chats WHERE id=? AND user_id=?").run(Number(req.params.id), req.user.id);
  if (!result.changes) return sendError(res, 404, "المحادثة غير موجودة.");
  res.json({ ok: true });
});
app.post("/api/chat", authRequired, async (req, res) => {
  if (!requireGemini(res)) return;
  if (!checkDailyUsage(req.user.id)) return sendError(res, 429, "بلغت حدود الاستخدام اليومية المتاحة للحساب أو للمنصة. حاول غداً.");
  const message = String(req.body?.message || "").trim().slice(0, 12000);
  if (!message) return sendError(res, 400, "اكتب سؤالك أولاً.");
  let chatId = Number(req.body?.chatId || 0);
  let chat;
  if (chatId) chat = db.prepare("SELECT id,title FROM chats WHERE id=? AND user_id=?").get(chatId, req.user.id);
  if (!chat) {
    const title = message.slice(0, 54);
    const result = db.prepare("INSERT INTO chats(user_id,title) VALUES(?,?)").run(req.user.id, title);
    chatId = Number(result.lastInsertRowid);
    chat = { id: chatId, title };
  }
  const history = db.prepare("SELECT role,content FROM messages WHERE chat_id=? ORDER BY id DESC LIMIT 12").all(chatId).reverse();
  const contents = [...history, { role: "user", content: message }].map(m => ({
    role: m.role === "assistant" ? "model" : "user",
    parts: [{ text: m.content }]
  }));
  try {
    const answer = await geminiResponse({
      contents,
      instructions: "أنت المدرس الذكي في منصة AHMED AI، منصة تعليمية عامة. اشرح بوضوح وبأسلوب مناسب للطلاب، وأجب بلغة المستخدم. قسّم الشرح إلى خطوات وأمثلة عند الحاجة، وشجّع على الفهم لا مجرد نسخ الإجابات. لا تخترع معلومات أو مراجع، واذكر عندما لا تكون متأكداً. حافظ على إجابات آمنة ومحترمة ومناسبة للطلاب، ولا تطلب من المستخدم كلمات المرور أو بياناته الشخصية الحساسة.",
      maxOutputTokens: 1500
    });
    const insert = db.prepare("INSERT INTO messages(chat_id,user_id,role,content) VALUES(?,?,?,?)");
    const save = db.transaction(() => {
      insert.run(chatId, req.user.id, "user", message);
      insert.run(chatId, req.user.id, "assistant", answer);
      db.prepare("UPDATE chats SET updated_at=CURRENT_TIMESTAMP WHERE id=?").run(chatId);
      recordUsage(req.user.id);
    });
    save();
    res.json({ chatId, answer });
  } catch (error) { apiError(res, error); }
});

// PDF files
app.get("/api/files", authRequired, (req, res) => {
  const files = db.prepare("SELECT id,filename,bytes,created_at FROM user_files WHERE user_id=? ORDER BY id DESC").all(req.user.id);
  res.json({ files });
});
app.post("/api/files", authRequired, (req, res) => {
  upload.single("file")(req, res, async error => {
    if (error) return sendError(res, 400, error.message || "تعذر رفع الملف.");
    if (!req.file) return sendError(res, 400, "اختر ملف PDF.");
    if (req.file.buffer.subarray(0, 5).toString("ascii") !== "%PDF-") return sendError(res, 400, "الملف المحدد ليس ملف PDF صالحاً.");
    if (!requireGemini(res)) return;
    if (!checkDailyUsage(req.user.id)) return sendError(res, 429, "بلغت حدود الاستخدام اليومية المتاحة للحساب أو للمنصة. حاول غداً.");
    try {
      const safeName = path.basename(req.file.originalname).slice(0, 150);
      // Keep the PDF in the app's private database; send it to Gemini only when the user requests an action.
      const result = db.prepare("INSERT INTO user_files(user_id,filename,gemini_pdf,bytes) VALUES(?,?,?,?)")
        .run(req.user.id, safeName, req.file.buffer, req.file.size);
      recordUsage(req.user.id);
      res.json({ file: { id: result.lastInsertRowid, filename: safeName, bytes: req.file.size } });
    } catch (err) { apiError(res, err); }
  });
});
app.delete("/api/files/:id", authRequired, (req, res) => {
  const result = db.prepare("DELETE FROM user_files WHERE id=? AND user_id=?").run(Number(req.params.id), req.user.id);
  if (!result.changes) return sendError(res, 404, "الملف غير موجود.");
  res.json({ ok: true });
});
app.post("/api/files/:id/action", authRequired, async (req, res) => {
  if (!requireGemini(res)) return;
  if (!checkDailyUsage(req.user.id)) return sendError(res, 429, "بلغت حدود الاستخدام اليومية المتاحة للحساب أو للمنصة. حاول غداً.");
  const file = db.prepare("SELECT * FROM user_files WHERE id=? AND user_id=?").get(Number(req.params.id), req.user.id);
  if (!file) return sendError(res, 404, "الملف غير موجود.");
  const action = String(req.body?.action || "");
  const prompts = {
    summary: "لخّص هذا الملف باللغة التي يطلبها المستخدم أو بلغة الملف. أنشئ ملخصاً منظماً بالعناوين والنقاط، واشرح المصطلحات الأساسية، ولا تضف معلومات غير موجودة في الملف.",
    quiz: "اقرأ الملف المرفق أولاً وحدد موضوعاته ومستوى الطلاب ومصطلحاته. أنشئ بالضبط 10 أسئلة اختيار من متعدد، وكل سؤال له 4 اختيارات مختلفة وإجابة صحيحة واحدة فقط. يجب أن تكون كل معلومة لازمة للإجابة موجودة بوضوح في الملف نفسه؛ لا تستخدم معلوماتك العامة لسد أي نقص ولا تستنتج تفاصيل غير منصوص عليها. نوّع الأسئلة بين الفهم والتطبيق والتذكر، ولا تكرر الفكرة نفسها. لكل سؤال أرفق رقم الصفحة التي استندت إليها (إن أمكن تحديدها) ومقتطفاً قصيراً حرفياً أو قريباً جداً من نص الملف يدعم الإجابة، ثم تفسيراً مختصراً بلغة الملف. اكتب العربية الفصحى السليمة دون أخطاء إملائية أو كلمات مشوهة، وراجع المصطلحات العلمية كما وردت في الملف. اكتب المعادلات بصيغة LaTeX صحيحة محاطة بعلامة دولار واحدة من الجهتين مثل $n = c/v$، ولا تضع علامات الدولار حول الكلام العادي. لا تجعل الاختيارات ملتبسة أو تجعل أكثر من خيار صحيحاً. راجع بنفسك كل سؤال والإجابة والمقتطف قبل الإخراج. أخرج JSON فقط وفق البنية المحددة.",
    flashcards: "أنشئ 12 بطاقة تعليمية من محتوى الملف. استخدم التنسيق: السؤال: ... ثم الإجابة: ... لكل بطاقة. ركّز على المفاهيم والتعاريف المهمة."
  };
  if (!prompts[action]) return sendError(res, 400, "نوع العملية غير معروف.");
  try {
    if (!file.gemini_pdf) {
      return sendError(res, 410, "هذا الملف رُفع في إصدار سابق ولا توجد نسخته المحفوظة على الخادم. احذفه ثم ارفعه من جديد.");
    }
    const contents = [{
      role: "user",
      parts: [
        { inline_data: { mime_type: "application/pdf", data: Buffer.from(file.gemini_pdf).toString("base64") } },
        { text: prompts[action] }
      ]
    }];
    const instructions = "أنت مساعد تعليمي دقيق في AHMED AI. المصدر الوحيد المسموح به هو ملف PDF المرفق. لا تخترع معلومات أو أرقام صفحات أو اقتباسات. إذا لم يدعم الملف سؤالاً بوضوح فلا تضعه. حافظ على لغة الملف ومستوى الطلاب ومصطلحاته. استخدم عربية سليمة ومراجعة إملائياً، ولا تنتج كلمات مكسّرة أو أخطاء OCR. اكتب المعادلات بصيغة LaTeX بين علامتي دولار مفردتين فقط. عند إنشاء اختبار، التزم حرفياً بمخطط JSON المطلوب، واجعل لكل سؤال إجابة صحيحة واحدة فقط.";
    const quizSchema = {
      type: "object",
      properties: {
        title: { type: "string" },
        questions: {
          type: "array",
          items: {
            type: "object",
            properties: {
              question: { type: "string" },
              options: { type: "array", items: { type: "string" } },
              correctIndex: { type: "integer" },
              explanation: { type: "string" },
              evidence: { type: "string" },
              page: { type: "integer" }
            },
            required: ["question", "options", "correctIndex", "explanation", "evidence"]
          }
        }
      },
      required: ["title", "questions"]
    };
    const answer = await geminiResponse({
      contents,
      instructions,
      maxOutputTokens: action === "summary" ? 3000 : 5000,
      responseSchema: action === "quiz" ? quizSchema : null
    });
    if (action === "quiz") {
      let quiz;
      try { quiz = JSON.parse(answer); } catch { throw new Error("تعذر قراءة الاختبار المنظم. حاول مرة أخرى."); }
      if (!quiz || !Array.isArray(quiz.questions) || quiz.questions.length !== 10) {
        throw new Error("لم يُنشأ 10 أسئلة مكتملة من الملف. حاول مرة أخرى.");
      }
      const seen = new Set();
      for (const q of quiz.questions) {
        const normalized = String(q.question || "").toLocaleLowerCase().replace(/[\W_]+/g, "").slice(0, 180);
        if (!normalized || seen.has(normalized)) throw new Error("تضمن الاختبار سؤالاً فارغاً أو مكرراً. أعد المحاولة.");
        seen.add(normalized);
        if (!Array.isArray(q.options) || q.options.length !== 4 || q.options.some(x => typeof x !== "string" || !x.trim()) || new Set(q.options.map(x => x.trim())).size !== 4) {
          throw new Error("بعض الأسئلة لا تحتوي أربعة اختيارات مختلفة. أعد المحاولة.");
        }
        if (!Number.isInteger(q.correctIndex) || q.correctIndex < 0 || q.correctIndex > 3 || !String(q.explanation || "").trim() || !String(q.evidence || "").trim()) {
          throw new Error("تعذر التحقق من إجابة أو دليل أحد الأسئلة. أعد المحاولة.");
        }
        if (q.page !== undefined && q.page !== null && (!Number.isInteger(q.page) || q.page < 1)) delete q.page;
      }
      recordUsage(req.user.id);
      return res.json({ action, filename: file.filename, quiz });
    }
    recordUsage(req.user.id);
    res.json({ action, filename: file.filename, result: answer });
  } catch (error) { apiError(res, error); }
});

// Admin
app.get("/api/admin/stats", authRequired, requireAdmin, (_req, res) => {
  const users = db.prepare("SELECT COUNT(*) AS count FROM users").get().count;
  const chats = db.prepare("SELECT COUNT(*) AS count FROM chats").get().count;
  const files = db.prepare("SELECT COUNT(*) AS count FROM user_files").get().count;
  const requestsToday = db.prepare("SELECT COUNT(*) AS count FROM ai_usage WHERE created_at >= datetime('now','start of day')").get().count;
  const recentUsers = db.prepare("SELECT id,name,email,role,plan,created_at FROM users ORDER BY id DESC LIMIT 100").all();
  res.json({ stats: { users, chats, files, requestsToday }, users: recentUsers });
});
app.patch("/api/admin/users/:id/plan", authRequired, requireAdmin, (req, res) => {
  const plan = String(req.body?.plan || "");
  if (!["free", "pro"].includes(plan)) return sendError(res, 400, "الخطة غير صحيحة.");
  const result = db.prepare("UPDATE users SET plan=? WHERE id=?").run(plan, Number(req.params.id));
  if (!result.changes) return sendError(res, 404, "المستخدم غير موجود.");
  res.json({ ok: true });
});

// Basic app health
app.get("/api/health", (_req, res) => res.json({ ok: true, app: "AHMED AI", provider: "Google Gemini", model: GEMINI_MODEL, aiConfigured: Boolean(GEMINI_API_KEY) }));

app.get("*", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.use((err, _req, res, _next) => {
  console.error(err);
  if (err instanceof multer.MulterError) return sendError(res, 400, "حجم الملف أكبر من الحد المسموح أو تعذر رفعه.");
  return sendError(res, 500, "حدث خطأ غير متوقع.");
});

app.listen(PORT, () => {
  console.log(`AHMED AI listening on port ${PORT}`);
  console.log(`Google Gemini: ${GEMINI_API_KEY ? `configured (${GEMINI_MODEL})` : "NOT CONFIGURED — set GEMINI_API_KEY"}`);
});
