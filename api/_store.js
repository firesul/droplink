import crypto from "node:crypto";
import { put, get, list, del, BlobPreconditionFailedError } from "@vercel/blob";

const META_PREFIX = "meta/";
const PAYLOAD_PREFIX = "payloads/";
const SESSION_COOKIE = "droplink_sid";

export const MAX_FILE_BYTES = 4 * 1024 * 1024; // 4 MB plaintext
export const AES_GCM_OVERHEAD = 28; // 12-byte IV + 16-byte GCM auth tag
export const MAX_ENCRYPTED_BYTES = MAX_FILE_BYTES + AES_GCM_OVERHEAD;
export const MAX_PASSWORD_LENGTH = 256;
export const VALID_DURATIONS = new Set(["15m", "1h", "24h", "7d"]);

const MIME_RE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}(?:\s*;\s*[a-z0-9-]+=[a-z0-9._-]+)*$/i;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.name = "HttpError";
    this.statusCode = statusCode;
  }
}

export function applySecurityHeaders(res) {
  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
}

export function parseCookies(req) {
  const header = req.headers?.cookie || "";
  const out = Object.create(null);
  if (typeof header !== "string" || !header) return out;
  for (const pair of header.split(";")) {
    const idx = pair.indexOf("=");
    if (idx <= 0) continue;
    const k = pair.slice(0, idx).trim();
    if (!k) continue;
    const rawVal = pair.slice(idx + 1).trim();
    try {
      out[k] = decodeURIComponent(rawVal);
    } catch (_) {
      out[k] = rawVal;
    }
  }
  return out;
}

export function hashOwnerToken(token) {
  return crypto.createHash("sha256").update(String(token)).digest("hex");
}

export function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (!/^[a-f0-9]+$/i.test(a) || !/^[a-f0-9]+$/i.test(b) || a.length !== b.length) {
    return false;
  }
  const bufA = Buffer.from(a.toLowerCase(), "hex");
  const bufB = Buffer.from(b.toLowerCase(), "hex");
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function appendSetCookie(res, cookieValue) {
  const existing = res.getHeader?.("Set-Cookie");
  if (!existing) {
    res.setHeader("Set-Cookie", cookieValue);
  } else if (Array.isArray(existing)) {
    res.setHeader("Set-Cookie", [...existing, cookieValue]);
  } else {
    res.setHeader("Set-Cookie", [existing, cookieValue]);
  }
}

export function getOrCreateOwnerHash(req, res) {
  const cookies = parseCookies(req);
  let sid = cookies[SESSION_COOKIE];
  if (!sid || !/^[a-f0-9]{64}$/i.test(sid)) {
    sid = crypto.randomBytes(32).toString("hex");
    const proto = String(req.headers?.["x-forwarded-proto"] || "")
      .split(",")[0]
      .trim()
      .toLowerCase();
    const isHttps = proto === "https" || process.env.VERCEL === "1";
    const flags = [
      `${SESSION_COOKIE}=${sid}`,
      "Path=/",
      "HttpOnly",
      "SameSite=Lax",
      "Max-Age=2592000"
    ];
    if (isHttps) flags.push("Secure");
    appendSetCookie(res, flags.join("; "));
  } else {
    sid = sid.toLowerCase();
  }
  return hashOwnerToken(sid);
}

export function getExistingOwnerHash(req) {
  const cookies = parseCookies(req);
  const sid = cookies[SESSION_COOKIE];
  if (!sid || !/^[a-f0-9]{64}$/i.test(sid)) return null;
  return hashOwnerToken(sid.toLowerCase());
}

export function metaPathname(codigo) {
  return `${META_PREFIX}${codigo}.json`;
}

export function payloadPathname(codigo) {
  return `${PAYLOAD_PREFIX}${codigo}.bin`;
}

export function normalizeCode(codigo) {
  if (typeof codigo !== "string") return "";
  return codigo.trim().toLowerCase();
}

export function isValidCode(codigo) {
  return typeof codigo === "string" && /^dl-[a-f0-9]{6,16}$/.test(codigo);
}

export function sanitizeFilename(rawName) {
  if (typeof rawName !== "string") return "";
  // Take only the base filename component (strip directory/path traversal)
  let clean = rawName
    .replace(/[\x00-\x1f\x7f]/g, "")
    .replace(/\\/g, "/");
  const lastSlash = clean.lastIndexOf("/");
  if (lastSlash >= 0) {
    clean = clean.slice(lastSlash + 1);
  }
  clean = clean.replace(/\s+/g, " ").trim().slice(0, 255);
  if (!clean || clean === "." || clean === "..") return "";
  return clean;
}

export function sanitizeMimeType(rawMime, { rejectControlChars = false } = {}) {
  if (rawMime === undefined || rawMime === null || rawMime === "") {
    return "application/octet-stream";
  }
  if (typeof rawMime !== "string") {
    throw new HttpError(400, "Tipo MIME inválido.");
  }
  if (rejectControlChars && CONTROL_CHARS_RE.test(rawMime)) {
    throw new HttpError(400, "Tipo MIME contiene caracteres no permitidos.");
  }
  const trimmed = rawMime.trim().slice(0, 120);
  if (!trimmed || !MIME_RE.test(trimmed)) {
    return "application/octet-stream";
  }
  return trimmed;
}

export function decodeBase64MetaHeader(headerValue) {
  if (typeof headerValue !== "string" || !headerValue.trim()) {
    throw new HttpError(400, "Metadatos de transferencia faltantes.");
  }
  const clean = headerValue.trim();
  if (clean.length > 4096 || clean.length % 4 !== 0 || !BASE64_RE.test(clean)) {
    throw new HttpError(400, "Metadatos con formato Base64 inválido.");
  }
  let parsed;
  try {
    const jsonText = Buffer.from(clean, "base64").toString("utf-8");
    parsed = JSON.parse(jsonText);
  } catch (_) {
    throw new HttpError(400, "Metadatos con formato JSON inválido.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "Metadatos con estructura inválida.");
  }
  return parsed;
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 32).toString("hex");
  return { salt, hash };
}

export function verifyPassword(password, salt, expectedHash) {
  if (
    typeof password !== "string" ||
    password.length === 0 ||
    password.length > MAX_PASSWORD_LENGTH ||
    typeof salt !== "string" ||
    !salt ||
    typeof expectedHash !== "string" ||
    !/^[a-f0-9]{64}$/i.test(expectedHash)
  ) {
    return false;
  }
  const derived = crypto.scryptSync(password, salt, 32);
  const expected = Buffer.from(expectedHash, "hex");
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

export function computeExpiration(duracion) {
  const now = new Date();
  switch (duracion) {
    case "15m":
      now.setMinutes(now.getMinutes() + 15);
      break;
    case "1h":
      now.setHours(now.getHours() + 1);
      break;
    case "24h":
      now.setHours(now.getHours() + 24);
      break;
    case "7d":
      now.setDate(now.getDate() + 7);
      break;
    default:
      now.setHours(now.getHours() + 24);
  }
  return now;
}

export function formatSqlDate(date) {
  return date.toISOString().replace("T", " ").substring(0, 19);
}

export async function readMetaWithEtag(codigo) {
  try {
    const res = await get(metaPathname(codigo), {
      access: "private",
      useCache: false
    });
    if (!res || res.statusCode !== 200 || !res.stream) return null;
    const text = await new Response(res.stream).text();
    const meta = JSON.parse(text);
    if (!meta || typeof meta !== "object") return null;
    return {
      meta,
      etag: res.blob?.etag || null
    };
  } catch (_) {
    return null;
  }
}

export async function readMeta(codigo) {
  const entry = await readMetaWithEtag(codigo);
  return entry ? entry.meta : null;
}

export async function writeMeta(meta, ifMatch = null) {
  const options = {
    access: "private",
    allowOverwrite: true,
    addRandomSuffix: false,
    contentType: "application/json",
    cacheControlMaxAge: 60
  };
  if (ifMatch) {
    options.ifMatch = ifMatch;
  }
  return await put(metaPathname(meta.codigo), JSON.stringify(meta), options);
}

export async function deletePayloadSafely(codigo, payloadUrl = null) {
  const targets = [];
  if (payloadUrl) targets.push(payloadUrl);
  targets.push(payloadPathname(codigo));

  for (const target of targets) {
    try {
      await del(target);
      return;
    } catch (_) {
      // Fallback to next identifier or ignore already-deleted blobs
    }
  }
}

export async function enforceExpiration(meta, etag = null) {
  if (!meta) return null;
  if (meta.estado !== "activo") return meta;

  let newState = null;
  if (meta.expira_iso) {
    const expMs = new Date(meta.expira_iso).getTime();
    if (Number.isFinite(expMs) && Date.now() >= expMs) {
      newState = "expirado";
    }
  }
  if (!newState && Number(meta.descargas_hechas) >= Number(meta.descargas_max)) {
    newState = "agotado";
  }

  if (newState) {
    const oldPayloadUrl = meta.payload_url;
    meta.estado = newState;
    meta.payload_url = null;
    try {
      await writeMeta(meta, etag);
    } catch (err) {
      if (!(err instanceof BlobPreconditionFailedError)) {
        try {
          await writeMeta(meta);
        } catch (_) {}
      }
    }
    await deletePayloadSafely(meta.codigo, oldPayloadUrl);
  }

  return meta;
}

export function toPublicMeta(meta) {
  return {
    codigo: meta.codigo,
    nombre: meta.nombre,
    tipo: sanitizeMimeType(meta.tipo),
    tamano: meta.tamano,
    descargas_max: meta.descargas_max,
    descargas_hechas: meta.descargas_hechas,
    expira: meta.expira,
    expira_iso: meta.expira_iso,
    estado: meta.estado,
    requiere_password: Boolean(meta.password_hash),
    fecha_creacion: meta.fecha_creacion
  };
}

export async function listAllMetas(maxItems = 500) {
  const allBlobs = [];
  let cursor;
  let hasMore = true;

  while (hasMore && allBlobs.length < maxItems) {
    const page = await list({
      prefix: META_PREFIX,
      limit: Math.min(100, maxItems - allBlobs.length),
      cursor
    });
    allBlobs.push(...page.blobs);
    hasMore = Boolean(page.hasMore && page.cursor);
    cursor = page.cursor;
  }

  const items = [];
  const BATCH_SIZE = 20;
  for (let i = 0; i < allBlobs.length; i += BATCH_SIZE) {
    const slice = allBlobs.slice(i, i + BATCH_SIZE);
    const batchResults = await Promise.all(
      slice.map(async (b) => {
        try {
          const res = await get(b.pathname, {
            access: "private",
            useCache: false
          });
          if (!res || res.statusCode !== 200 || !res.stream) return null;
          const text = await new Response(res.stream).text();
          const meta = JSON.parse(text);
          if (!meta || typeof meta !== "object") return null;
          return await enforceExpiration(meta, res.blob?.etag || null);
        } catch (_) {
          return null;
        }
      })
    );
    for (const item of batchResults) {
      if (item) items.push(item);
    }
  }

  return items.sort((a, b) => {
    const tb = new Date(b.fecha_creacion_iso || b.fecha_creacion || 0).getTime() || 0;
    const ta = new Date(a.fecha_creacion_iso || a.fecha_creacion || 0).getTime() || 0;
    return tb - ta;
  });
}

export async function readRawBody(req, maxBytes = MAX_ENCRYPTED_BYTES) {
  if (Buffer.isBuffer(req.body)) {
    if (req.body.length > maxBytes) {
      throw new HttpError(413, "El archivo excede el límite máximo permitido (4 MB).");
    }
    return req.body;
  }

  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new HttpError(413, "El archivo excede el límite máximo permitido (4 MB).");
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

export async function readJsonBody(req) {
  if (req.body !== undefined) {
    if (req.body === null) {
      throw new HttpError(400, "Cuerpo JSON inválido.");
    }
    if (typeof req.body === "string") {
      if (!req.body.trim()) return {};
      let parsed;
      try {
        parsed = JSON.parse(req.body);
      } catch (_) {
        throw new HttpError(400, "Cuerpo JSON mal formado.");
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new HttpError(400, "El cuerpo JSON debe ser un objeto.");
      }
      return parsed;
    }
    if (Buffer.isBuffer(req.body)) {
      if (!req.body.length) return {};
      let parsed;
      try {
        parsed = JSON.parse(req.body.toString("utf-8"));
      } catch (_) {
        throw new HttpError(400, "Cuerpo JSON mal formado.");
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new HttpError(400, "El cuerpo JSON debe ser un objeto.");
      }
      return parsed;
    }
    if (typeof req.body === "object") {
      if (Array.isArray(req.body)) {
        throw new HttpError(400, "El cuerpo JSON debe ser un objeto.");
      }
      return req.body;
    }
    throw new HttpError(400, "Cuerpo JSON inválido.");
  }

  const raw = await readRawBody(req, 64 * 1024);
  if (!raw.length) return {};
  let parsed;
  try {
    parsed = JSON.parse(raw.toString("utf-8"));
  } catch (_) {
    throw new HttpError(400, "Cuerpo JSON mal formado.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new HttpError(400, "El cuerpo JSON debe ser un objeto.");
  }
  return parsed;
}
