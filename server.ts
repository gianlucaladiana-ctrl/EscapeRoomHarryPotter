import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { NextFunction, Request, Response } from 'express';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { DEFAULT_ESCAPE_ROOM_CONFIG } from './src/data/defaultEscapeRoom.ts';
import type {
  EscapeRoomConfig,
  EscapeSlide,
  Hotspot,
  PublicEscapeRoomConfig,
  PublicEscapeSlide,
} from './src/types/escapeRoom.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = path.resolve(__dirname, 'data');
const CONFIG_FILE = path.resolve(DATA_DIR, 'escape-room-config.json');
const AUTH_FILE = path.resolve(DATA_DIR, 'teacher-auth.json');
const SESSION_KEY_FILE = path.resolve(DATA_DIR, 'session-secret.key');

if (
  !CONFIG_FILE.startsWith(DATA_DIR + path.sep) ||
  !AUTH_FILE.startsWith(DATA_DIR + path.sep) ||
  !SESSION_KEY_FILE.startsWith(DATA_DIR + path.sep)
) {
  throw new Error('Invalid data file path configuration');
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

interface StoredAuth {
  salt: string;
  hash: string;
  updatedAt: string;
}

function hashPassword(password: string, saltHex?: string): { salt: string; hash: string } {
  const salt = saltHex ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
}

function timingSafeEqualString(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a).digest();
  const hashB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function verifyPasswordAgainstScrypt(password: string, stored: StoredAuth): boolean {
  const derived = crypto.scryptSync(password, stored.salt, 64);
  const expected = Buffer.from(stored.hash, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function readStoredAuth(): StoredAuth | null {
  try {
    if (!fs.existsSync(AUTH_FILE)) return null;
    const raw = fs.readFileSync(AUTH_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<StoredAuth>;
    if (typeof parsed.salt === 'string' && typeof parsed.hash === 'string') {
      return {
        salt: parsed.salt,
        hash: parsed.hash,
        updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
      };
    }
    return null;
  } catch {
    return null;
  }
}

function writeStoredAuth(auth: StoredAuth): void {
  ensureDataDir();
  fs.writeFileSync(AUTH_FILE, JSON.stringify(auth, null, 2), 'utf-8');
}

function getEnvTeacherPassword(): string {
  return (process.env.TEACHER_PASSWORD ?? '').trim();
}

function getAuthMode(): { setupRequired: boolean; usingEnvPassword: boolean } {
  const envPass = getEnvTeacherPassword();
  if (envPass.length > 0) {
    return { setupRequired: false, usingEnvPassword: true };
  }
  const stored = readStoredAuth();
  return { setupRequired: stored === null, usingEnvPassword: false };
}

// Stateless HMAC-signed bearer sessions persisted via server key (survives restarts)
const SESSION_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours
let cachedSessionKey: string | null = null;

function getSessionSecretKey(): string {
  if (cachedSessionKey) return cachedSessionKey;
  ensureDataDir();
  if (fs.existsSync(SESSION_KEY_FILE)) {
    const existing = fs.readFileSync(SESSION_KEY_FILE, 'utf-8').trim();
    if (existing.length >= 32) {
      cachedSessionKey = existing;
      return existing;
    }
  }
  const generated = crypto.randomBytes(32).toString('hex');
  fs.writeFileSync(SESSION_KEY_FILE, generated, 'utf-8');
  cachedSessionKey = generated;
  return generated;
}

function createSessionToken(): string {
  const expiry = Date.now() + SESSION_TTL_MS;
  const payload = String(expiry);
  const sig = crypto.createHmac('sha256', getSessionSecretKey()).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function isValidSessionToken(token: string | undefined): boolean {
  if (!token) return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [payload, sig] = parts;
  if (!/^\d+$/.test(payload) || !/^[0-9a-f]+$/i.test(sig)) return false;

  const expectedSig = crypto.createHmac('sha256', getSessionSecretKey()).update(payload).digest('hex');
  const sigBuf = Buffer.from(sig, 'hex');
  const expectedBuf = Buffer.from(expectedSig, 'hex');
  if (sigBuf.length !== expectedBuf.length) return false;
  if (!crypto.timingSafeEqual(sigBuf, expectedBuf)) return false;

  const expiry = Number(payload);
  return Number.isFinite(expiry) && Date.now() <= expiry;
}

function requireTeacherAuth(req: Request, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
  if (!isValidSessionToken(token)) {
    res.status(401).json({ error: 'Accesso docente non autorizzato o sessione scaduta.' });
    return;
  }
  next();
}

const BOOTSTRAPPED_ADMIN_EMAIL = 'ladiana.gianluca@devitidemarco.edu.it';
let cachedCerts: { certs: Record<string, string>; expiresAt: number } | null = null;

function readFirebaseProjectConfig(): { projectId: string; firestoreDatabaseId: string } | null {
  try {
    const cfgPath = path.resolve(__dirname, 'firebase-applet-config.json');
    if (!fs.existsSync(cfgPath)) return null;
    const raw = JSON.parse(fs.readFileSync(cfgPath, 'utf-8')) as {
      projectId?: string;
      firestoreDatabaseId?: string;
    };
    if (!raw.projectId) return null;
    return {
      projectId: raw.projectId,
      firestoreDatabaseId: raw.firestoreDatabaseId || '(default)',
    };
  } catch {
    return null;
  }
}

async function getFirebasePublicCerts(): Promise<Record<string, string>> {
  if (cachedCerts && Date.now() < cachedCerts.expiresAt) {
    return cachedCerts.certs;
  }
  const res = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
  );
  if (!res.ok) {
    throw new Error('Impossibile verificare i certificati Firebase Auth.');
  }
  const cacheControl = res.headers.get('cache-control') || '';
  const maxAgeMatch = /max-age=(\d+)/i.exec(cacheControl);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 300_000;
  const certs = (await res.json()) as Record<string, string>;
  cachedCerts = { certs, expiresAt: Date.now() + Math.max(60_000, ttlMs) };
  return certs;
}

async function verifyFirebaseAdminBearer(token: string | undefined): Promise<boolean> {
  if (!token) return false;
  if (isValidSessionToken(token)) return true;

  const fbCfg = readFirebaseProjectConfig();
  if (!fbCfg) return false;

  const parts = token.split('.');
  if (parts.length !== 3) return false;
  const [headerB64, payloadB64, sigB64] = parts;

  try {
    const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8')) as {
      alg?: string;
      kid?: string;
    };
    const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8')) as {
      aud?: string;
      iss?: string;
      sub?: string;
      exp?: number;
      iat?: number;
      auth_time?: number;
      email?: string;
      email_verified?: boolean;
    };

    if (header.alg !== 'RS256' || !header.kid) return false;
    const nowSec = Math.floor(Date.now() / 1000);
    if (
      payload.aud !== fbCfg.projectId ||
      payload.iss !== `https://securetoken.google.com/${fbCfg.projectId}` ||
      typeof payload.sub !== 'string' ||
      payload.sub.length === 0 ||
      typeof payload.exp !== 'number' ||
      payload.exp <= nowSec ||
      typeof payload.iat !== 'number' ||
      payload.iat > nowSec + 300 ||
      typeof payload.auth_time !== 'number' ||
      payload.auth_time > nowSec + 300 ||
      payload.email_verified !== true
    ) {
      return false;
    }

    const certs = await getFirebasePublicCerts();
    const certPem = certs[header.kid];
    if (!certPem) return false;

    const verifier = crypto.createVerify('RSA-SHA256');
    verifier.update(`${headerB64}.${payloadB64}`);
    verifier.end();
    const signatureValid = verifier.verify(certPem, Buffer.from(sigB64, 'base64url'));
    if (!signatureValid) return false;

    if (payload.email?.toLowerCase() === BOOTSTRAPPED_ADMIN_EMAIL) {
      return true;
    }

    const adminUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
      fbCfg.projectId
    )}/databases/${encodeURIComponent(fbCfg.firestoreDatabaseId)}/documents/admins/${encodeURIComponent(
      payload.sub
    )}`;
    const adminRes = await fetch(adminUrl, {
      headers: { Authorization: `Bearer ${token}` },
    });
    return adminRes.ok;
  } catch {
    return false;
  }
}

interface ExportFileEntry {
  path: string;
  size: number;
  publicUrl?: string;
}

const EXPORT_ROOT_FILES = new Set([
  'index.html',
  'package.json',
  'tsconfig.json',
  'vite.config.ts',
  'server.ts',
  'metadata.json',
  'eslint.config.js',
  '.env.example',
  '.gitignore',
  'firestore.rules',
  'firebase-blueprint.json',
  'security_spec.md',
  'firebase-applet-config.json',
]);

function collectProjectExportFiles(): ExportFileEntry[] {
  const entries: ExportFileEntry[] = [];

  for (const name of EXPORT_ROOT_FILES) {
    const abs = path.resolve(__dirname, name);
    if (fs.existsSync(abs)) {
      const stat = fs.lstatSync(abs);
      if (stat.isFile() && !stat.isSymbolicLink()) {
        entries.push({ path: name, size: stat.size });
      }
    }
  }

  const walkDir = (relDir: string, publicPrefix?: string) => {
    const absDir = path.resolve(__dirname, relDir);
    if (!fs.existsSync(absDir)) return;
    const dirents = fs.readdirSync(absDir, { withFileTypes: true });
    for (const d of dirents) {
      if (d.isSymbolicLink()) continue;
      const relPath = path.posix.join(relDir, d.name);
      const absPath = path.resolve(__dirname, relPath);
      if (!absPath.startsWith(__dirname + path.sep)) continue;
      if (d.isDirectory()) {
        walkDir(relPath, publicPrefix ? path.posix.join(publicPrefix, d.name) : undefined);
      } else if (d.isFile()) {
        const stat = fs.lstatSync(absPath);
        entries.push({
          path: relPath,
          size: stat.size,
          ...(publicPrefix ? { publicUrl: path.posix.join(publicPrefix, d.name) } : {}),
        });
      }
    }
  };

  walkDir('src');
  walkDir('public', '/');
  return entries;
}

function readEscapeRoomConfig(): EscapeRoomConfig {
  try {
    if (fs.existsSync(CONFIG_FILE)) {
      const raw = fs.readFileSync(CONFIG_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as EscapeRoomConfig;
      if (parsed && Array.isArray(parsed.slides) && parsed.slides.length > 0) {
        return {
          ...parsed,
          musicEnabledByDefault: parsed.musicEnabledByDefault !== false,
        };
      }
    }
  } catch {
    // Fallback to default below
  }
  return structuredClone(DEFAULT_ESCAPE_ROOM_CONFIG);
}

function writeEscapeRoomConfig(config: EscapeRoomConfig): void {
  ensureDataDir();
  fs.writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2), 'utf-8');
}

function isSafeImageUrl(url: string): boolean {
  const trimmed = url.trim();
  if (trimmed.startsWith('/assets/') || trimmed.startsWith('/src/assets/')) return true;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function sanitizeConfigInput(raw: unknown): EscapeRoomConfig | null {
  if (!raw || typeof raw !== 'object') return null;
  const input = raw as Partial<EscapeRoomConfig>;

  if (!Array.isArray(input.slides) || input.slides.length < 1 || input.slides.length > 30) {
    return null;
  }

  const padlock = Array.isArray(input.padlockCode) && input.padlockCode.length === 3
    ? input.padlockCode.map((d) => {
        const clean = String(d ?? '0').trim().slice(0, 1);
        return /^[0-9]$/.test(clean) ? clean : '0';
      })
    : ['7', '3', '4'];

  const sanitizedSlides: EscapeSlide[] = [];
  for (let i = 0; i < input.slides.length; i++) {
    const s = input.slides[i];
    if (!s || typeof s !== 'object') return null;

    const bgUrl = typeof s.backgroundUrl === 'string' && isSafeImageUrl(s.backgroundUrl)
      ? s.backgroundUrl.trim()
      : DEFAULT_ESCAPE_ROOM_CONFIG.slides[0].backgroundUrl;

    const hotspots: Hotspot[] = Array.isArray(s.hotspots)
      ? s.hotspots.slice(0, 12).map((h, idx) => ({
          id: typeof h.id === 'string' && h.id.trim() ? h.id.trim() : `hs-${i + 1}-${idx + 1}`,
          label: typeof h.label === 'string' ? h.label.trim().slice(0, 80) : 'Oggetto',
          x: Math.min(95, Math.max(5, Number(h.x) || 50)),
          y: Math.min(95, Math.max(5, Number(h.y) || 50)),
          icon: ['sparkles', 'book', 'key', 'scroll', 'cpu', 'wand', 'flask', 'lock', 'search'].includes(h.icon)
            ? h.icon
            : 'sparkles',
          hoverHint: typeof h.hoverHint === 'string' ? h.hoverHint.trim().slice(0, 260) : '',
          clickContent: typeof h.clickContent === 'string' ? h.clickContent.trim().slice(0, 800) : '',
          opensChallenge: Boolean(h.opensChallenge),
        }))
      : [];

    const slideType =
      s.slideType === 'intro' || s.slideType === 'padlock' || s.slideType === 'farewell'
        ? s.slideType
        : 'challenge';
    const subject = ['Italiano', 'Informatica', 'Compresenza', 'Introduzione', 'Finale'].includes(s.subject)
      ? s.subject
      : 'Compresenza';

    let question = undefined;
    if (slideType === 'challenge' && s.question && typeof s.question === 'object') {
      const q = s.question;
      const opts = Array.isArray(q.options) ? q.options : ['', '', '', ''];
      const optionsTuple: [string, string, string, string] = [
        String(opts[0] ?? '').slice(0, 250),
        String(opts[1] ?? '').slice(0, 250),
        String(opts[2] ?? '').slice(0, 250),
        String(opts[3] ?? '').slice(0, 250),
      ];
      const correctIdx = Number(q.correctOptionIndex);
      const reward = q.rewardDigitSlot === 1 || q.rewardDigitSlot === 2 || q.rewardDigitSlot === 3
        ? q.rewardDigitSlot
        : null;

      const questionFormat: 'riddle' | 'multiple_choice' =
        q.format === 'riddle' ? 'riddle' : 'multiple_choice';

      question = {
        format: questionFormat,
        prompt: typeof q.prompt === 'string' ? q.prompt.trim().slice(0, 1200) : '',
        extraHint: typeof q.extraHint === 'string' ? q.extraHint.trim().slice(0, 400) : '',
        options: optionsTuple,
        correctOptionIndex: Number.isInteger(correctIdx) && correctIdx >= 0 && correctIdx <= 3 ? correctIdx : 0,
        acceptedAnswers: typeof q.acceptedAnswers === 'string' ? q.acceptedAnswers.trim().slice(0, 400) : '',
        explanation: typeof q.explanation === 'string' ? q.explanation.trim().slice(0, 800) : '',
        rewardDigitSlot: reward,
      };
    }

    sanitizedSlides.push({
      id: typeof s.id === 'string' && s.id.trim() ? s.id.trim() : `slide-${i + 1}`,
      order: i + 1,
      title: typeof s.title === 'string' && s.title.trim() ? s.title.trim().slice(0, 120) : `Stanza ${i + 1}`,
      subtitle: typeof s.subtitle === 'string' ? s.subtitle.trim().slice(0, 140) : '',
      subject,
      slideType,
      backgroundUrl: bgUrl,
      narrative: typeof s.narrative === 'string' ? s.narrative.trim().slice(0, 1500) : '',
      hotspots,
      question,
    });
  }

  return {
    schoolName: typeof input.schoolName === 'string' && input.schoolName.trim()
      ? input.schoolName.trim().slice(0, 120)
      : DEFAULT_ESCAPE_ROOM_CONFIG.schoolName,
    title: typeof input.title === 'string' && input.title.trim()
      ? input.title.trim().slice(0, 140)
      : DEFAULT_ESCAPE_ROOM_CONFIG.title,
    subtitle: typeof input.subtitle === 'string'
      ? input.subtitle.trim().slice(0, 180)
      : DEFAULT_ESCAPE_ROOM_CONFIG.subtitle,
    padlockCode: [padlock[0], padlock[1], padlock[2]],
    sequentialProgression: input.sequentialProgression !== false,
    showTimer: input.showTimer !== false,
    musicEnabledByDefault: input.musicEnabledByDefault !== false,
    victoryMessage: typeof input.victoryMessage === 'string' && input.victoryMessage.trim()
      ? input.victoryMessage.trim().slice(0, 800)
      : DEFAULT_ESCAPE_ROOM_CONFIG.victoryMessage,
    slides: sanitizedSlides,
    updatedAt: new Date().toISOString(),
  };
}

function toPublicConfig(config: EscapeRoomConfig): PublicEscapeRoomConfig {
  const publicSlides: PublicEscapeSlide[] = config.slides.map((slide) => {
    const { question, ...rest } = slide;
    if (!question) return rest;
    return {
      ...rest,
      question: {
        format: question.format,
        prompt: question.prompt,
        extraHint: question.extraHint,
        options: question.options,
        rewardDigitSlot: question.rewardDigitSlot,
      },
    };
  });

  return {
    schoolName: config.schoolName,
    title: config.title,
    subtitle: config.subtitle,
    sequentialProgression: config.sequentialProgression,
    showTimer: config.showTimer,
    musicEnabledByDefault: config.musicEnabledByDefault !== false,
    victoryMessage: config.victoryMessage,
    slides: publicSlides,
    updatedAt: config.updatedAt,
  };
}

function normalizeAnswerText(val: string): string {
  return val
    .trim()
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/\s+/g, ' ');
}

async function startServer(): Promise<void> {
  const app = express();
  app.use(express.json({ limit: '2mb' }));

  // Public student config (answers stripped)
  app.get('/api/escape-room', (_req, res) => {
    const config = readEscapeRoomConfig();
    res.json(toPublicConfig(config));
  });

  // Student answer verification (server-authoritative)
  app.post('/api/student/check-answer', (req, res) => {
    const { slideId, selectedOptionIndex, textAnswer } = req.body ?? {};
    if (typeof slideId !== 'string' || !slideId.trim()) {
      res.status(400).json({ error: 'ID stanza mancante.' });
      return;
    }

    const config = readEscapeRoomConfig();
    const slide = config.slides.find((s) => s.id === slideId);
    if (!slide || !slide.question) {
      res.status(404).json({ error: 'Prova non trovata per questa stanza.' });
      return;
    }

    const q = slide.question;
    let isCorrect = false;

    if (q.format === 'multiple_choice') {
      isCorrect = Number(selectedOptionIndex) === q.correctOptionIndex;
    } else {
      const normalizedInput = normalizeAnswerText(String(textAnswer ?? ''));
      if (normalizedInput.length > 0) {
        const acceptedList = q.acceptedAnswers
          .split(',')
          .map((item) => normalizeAnswerText(item))
          .filter(Boolean);
        isCorrect = acceptedList.includes(normalizedInput);
      }
    }

    if (!isCorrect) {
      res.json({
        correct: false,
        explanation: null,
        rewardDigitSlot: null,
        unlockedDigit: null,
      });
      return;
    }

    const slot = q.rewardDigitSlot;
    const unlockedDigit =
      slot === 1
        ? config.padlockCode[0]
        : slot === 2
          ? config.padlockCode[1]
          : slot === 3
            ? config.padlockCode[2]
            : null;

    res.json({
      correct: true,
      explanation: q.explanation,
      rewardDigitSlot: slot,
      unlockedDigit,
    });
  });

  // Student 3-digit padlock verification
  app.post('/api/student/check-padlock', (req, res) => {
    const { code } = req.body ?? {};
    if (!Array.isArray(code) || code.length !== 3) {
      res.status(400).json({ error: 'Inserisci esattamente 3 cifre.' });
      return;
    }

    const config = readEscapeRoomConfig();
    const attempt = code.map((d) => String(d ?? '').trim()).join('');
    const target = config.padlockCode.join('');

    if (attempt === target) {
      res.json({ unlocked: true, victoryMessage: config.victoryMessage });
    } else {
      res.json({ unlocked: false });
    }
  });

  // Teacher auth status
  app.get('/api/teacher/auth-status', (_req, res) => {
    res.json(getAuthMode());
  });

  // First-run teacher password bootstrap (only active if no env password & no saved hash)
  app.post('/api/teacher/setup-password', (req, res) => {
    const { setupRequired } = getAuthMode();
    if (!setupRequired) {
      res.status(409).json({ error: 'La password docente è già configurata.' });
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (password.length < 4) {
      res.status(400).json({ error: 'La password deve contenere almeno 4 caratteri.' });
      return;
    }

    const { salt, hash } = hashPassword(password);
    writeStoredAuth({ salt, hash, updatedAt: new Date().toISOString() });
    const token = createSessionToken();
    res.json({ token });
  });

  // Teacher login
  app.post('/api/teacher/login', (req, res) => {
    const password = typeof req.body?.password === 'string' ? req.body.password.trim() : '';
    if (!password) {
      res.status(400).json({ error: 'Inserisci la password docente.' });
      return;
    }

    const envPass = getEnvTeacherPassword();
    if (envPass.length > 0) {
      if (!timingSafeEqualString(password, envPass)) {
        res.status(401).json({ error: 'Password non corretta.' });
        return;
      }
      res.json({ token: createSessionToken() });
      return;
    }

    const stored = readStoredAuth();
    if (!stored) {
      res.status(409).json({ error: 'Nessuna password configurata: crea prima la password docente.' });
      return;
    }

    if (!verifyPasswordAgainstScrypt(password, stored)) {
      res.status(401).json({ error: 'Password non corretta.' });
      return;
    }

    res.json({ token: createSessionToken() });
  });

  // Teacher change password (only when not overridden by TEACHER_PASSWORD env var)
  app.post('/api/teacher/change-password', requireTeacherAuth, (req, res) => {
    if (getEnvTeacherPassword().length > 0) {
      res.status(400).json({
        error: 'La password è gestita dalla variabile d’ambiente TEACHER_PASSWORD del server.',
      });
      return;
    }

    const newPassword = typeof req.body?.newPassword === 'string' ? req.body.newPassword.trim() : '';
    if (newPassword.length < 4) {
      res.status(400).json({ error: 'La nuova password deve avere almeno 4 caratteri.' });
      return;
    }

    const { salt, hash } = hashPassword(newPassword);
    writeStoredAuth({ salt, hash, updatedAt: new Date().toISOString() });
    res.json({ ok: true });
  });

  // Authenticated Teacher config endpoints
  app.get('/api/teacher/config', requireTeacherAuth, (_req, res) => {
    res.json(readEscapeRoomConfig());
  });

  app.put('/api/teacher/config', requireTeacherAuth, (req, res) => {
    const sanitized = sanitizeConfigInput(req.body);
    if (!sanitized) {
      res.status(400).json({ error: 'Configurazione non valida. Verifica slide, domande e codice.' });
      return;
    }
    writeEscapeRoomConfig(sanitized);
    res.json(sanitized);
  });

  app.post('/api/teacher/reset', requireTeacherAuth, (_req, res) => {
    const resetConfig = structuredClone(DEFAULT_ESCAPE_ROOM_CONFIG);
    resetConfig.updatedAt = new Date().toISOString();
    writeEscapeRoomConfig(resetConfig);
    res.json(resetConfig);
  });

  app.get('/api/teacher/export-manifest', async (req, res) => {
    const authHeader = req.headers.authorization;
    const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
    const authorized = await verifyFirebaseAdminBearer(token);
    if (!authorized) {
      res.status(401).json({ error: 'Accesso docente non autorizzato per esportare il progetto.' });
      return;
    }
    res.json({ files: collectProjectExportFiles() });
  });

  app.get('/api/teacher/export-file', async (req, res) => {
    const authHeader = req.headers.authorization;
    const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : undefined;
    const authorized = await verifyFirebaseAdminBearer(token);
    if (!authorized) {
      res.status(401).json({ error: 'Accesso docente non autorizzato per esportare il file.' });
      return;
    }

    const reqPath = typeof req.query.path === 'string' ? req.query.path.trim() : '';
    const allowed = collectProjectExportFiles().find((f) => f.path === reqPath);
    if (!allowed) {
      res.status(404).json({ error: 'File non trovato o non consentito.' });
      return;
    }

    const absPath = path.resolve(__dirname, allowed.path);
    if (!absPath.startsWith(__dirname + path.sep) || !fs.existsSync(absPath)) {
      res.status(404).json({ error: 'File non disponibile.' });
      return;
    }

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Cache-Control', 'no-store');
    res.send(fs.readFileSync(absPath));
  });

  // Chunked 206 Partial Content streaming for large MP3 assets (keeps responses <= 1 MiB for Cloud Run)
  const MAX_AUDIO_CHUNK_BYTES = 1024 * 1024;
  app.get('/assets/aistudio/:filename', (req, res, next) => {
    const filename = req.params.filename;
    if (!filename.toLowerCase().endsWith('.mp3')) {
      next();
      return;
    }

    const audioDir = path.resolve(__dirname, 'public', 'assets', 'aistudio');
    const filePath = path.resolve(audioDir, filename);
    if (!filePath.startsWith(audioDir + path.sep) || !fs.existsSync(filePath)) {
      next();
      return;
    }

    const stat = fs.statSync(filePath);
    const totalSize = stat.size;
    const rangeHeader = req.headers.range;

    res.setHeader('Content-Type', 'audio/mpeg');
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'public, max-age=3600');

    let start = 0;
    let end = Math.min(totalSize - 1, MAX_AUDIO_CHUNK_BYTES - 1);

    if (rangeHeader) {
      const match = /^bytes=(\d*)-(\d*)$/.exec(rangeHeader.trim());
      if (!match) {
        res.status(416).setHeader('Content-Range', `bytes */${totalSize}`).end();
        return;
      }
      start = match[1] ? Number(match[1]) : 0;
      const requestedEnd = match[2] ? Number(match[2]) : totalSize - 1;

      if (!Number.isFinite(start) || start < 0 || start >= totalSize) {
        res.status(416).setHeader('Content-Range', `bytes */${totalSize}`).end();
        return;
      }

      end = Math.min(requestedEnd, totalSize - 1, start + MAX_AUDIO_CHUNK_BYTES - 1);
      if (end < start) {
        res.status(416).setHeader('Content-Range', `bytes */${totalSize}`).end();
        return;
      }
    }

    const chunkLength = end - start + 1;
    res.status(206);
    res.setHeader('Content-Range', `bytes ${start}-${end}/${totalSize}`);
    res.setHeader('Content-Length', String(chunkLength));

    const stream = fs.createReadStream(filePath, { start, end });
    stream.on('error', () => {
      if (!res.headersSent) {
        res.status(500).end();
      } else {
        res.end();
      }
    });
    stream.pipe(res);
  });

  // Vite dev middleware or production static assets
  const distDir = path.resolve(__dirname, 'dist');
  const distIndex = path.resolve(distDir, 'index.html');
  const isProd = process.env.NODE_ENV === 'production';

  if (isProd && !fs.existsSync(distIndex)) {
    try {
      const { build } = await import('vite');
      await build();
    } catch (buildErr) {
      console.error('Errore build automatico produzione:', buildErr);
    }
  }

  if (isProd && fs.existsSync(distIndex)) {
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(distIndex);
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        ...(isProd ? { hmr: false, ws: false } : {}),
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Escape Room ITET De Viti De Marco in ascolto su http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Errore avvio server:', err);
  process.exit(1);
});
