import crypto from "node:crypto";
import { put, get, list, del } from "@vercel/blob";

const META_PREFIX = "meta/";
const PAYLOAD_PREFIX = "payloads/";

export function metaPathname(codigo) {
  return `${META_PREFIX}${codigo}.json`;
}

export function payloadPathname(codigo) {
  return `${PAYLOAD_PREFIX}${codigo}.bin`;
}

export function isValidCode(codigo) {
  return typeof codigo === "string" && /^dl-[a-f0-9]{6,16}$/i.test(codigo);
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 32).toString("hex");
  return { salt, hash };
}

export function verifyPassword(password, salt, expectedHash) {
  if (!password || !salt || !expectedHash) return false;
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

export async function readMeta(codigo) {
  try {
    const res = await get(metaPathname(codigo), { access: "private" });
    if (!res || res.statusCode !== 200 || !res.stream) return null;
    const text = await new Response(res.stream).text();
    return JSON.parse(text);
  } catch (err) {
    return null;
  }
}

export async function writeMeta(meta) {
  await put(metaPathname(meta.codigo), JSON.stringify(meta), {
    access: "private",
    allowOverwrite: true,
    addRandomSuffix: false,
    contentType: "application/json"
  });
}

export async function deletePayloadSafely(meta) {
  if (meta.payload_url) {
    try {
      await del(meta.payload_url);
    } catch (_) {
      try {
        await del(payloadPathname(meta.codigo));
      } catch (_) {}
    }
    meta.payload_url = null;
  }
}

export async function enforceExpiration(meta) {
  if (!meta) return null;
  if (meta.estado === "activo" && meta.expira_iso) {
    const expMs = new Date(meta.expira_iso).getTime();
    if (Number.isFinite(expMs) && Date.now() >= expMs) {
      meta.estado = "expirado";
      await deletePayloadSafely(meta);
      await writeMeta(meta);
    }
  }
  return meta;
}

export function toPublicMeta(meta) {
  return {
    codigo: meta.codigo,
    nombre: meta.nombre,
    tipo: meta.tipo,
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

export async function listAllMetas() {
  const { blobs } = await list({ prefix: META_PREFIX, limit: 100 });
  const items = await Promise.all(
    blobs.map(async (b) => {
      try {
        const res = await get(b.pathname, { access: "private" });
        if (!res || res.statusCode !== 200 || !res.stream) return null;
        const text = await new Response(res.stream).text();
        const meta = JSON.parse(text);
        return await enforceExpiration(meta);
      } catch (_) {
        return null;
      }
    })
  );

  return items
    .filter(Boolean)
    .sort((a, b) => new Date(b.fecha_creacion_iso || b.fecha_creacion) - new Date(a.fecha_creacion_iso || a.fecha_creacion));
}

export async function readRawBody(req, maxBytes = 4 * 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error("El archivo excede el límite máximo permitido (4 MB).");
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

export async function readJsonBody(req) {
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) {
    return req.body;
  }
  const raw = await readRawBody(req, 64 * 1024);
  if (!raw.length) return {};
  return JSON.parse(raw.toString("utf-8"));
}
