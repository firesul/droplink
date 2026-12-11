import crypto from "node:crypto";
import { put } from "@vercel/blob";
import {
  isValidCode,
  hashPassword,
  computeExpiration,
  formatSqlDate,
  payloadPathname,
  readMeta,
  writeMeta,
  enforceExpiration,
  toPublicMeta,
  listAllMetas,
  readRawBody
} from "./_store.js";

export const config = {
  api: {
    bodyParser: false
  }
};

const VALID_DURATIONS = new Set(["15m", "1h", "24h", "7d"]);

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "GET") {
    try {
      const codigo = req.query?.codigo;
      if (codigo) {
        if (!isValidCode(codigo)) {
          return res.status(400).json({ status: "error", mensaje: "Código de transferencia inválido." });
        }
        const meta = await enforceExpiration(await readMeta(codigo));
        if (!meta) {
          return res.status(404).json({ status: "error", mensaje: "Transferencia no encontrada." });
        }
        return res.status(200).json({ status: "success", data: toPublicMeta(meta) });
      }

      const metas = await listAllMetas();
      return res.status(200).json({
        status: "success",
        data: metas.map(toPublicMeta)
      });
    } catch (err) {
      return res.status(500).json({ status: "error", mensaje: "Error al consultar transferencias." });
    }
  }

  if (req.method === "POST") {
    try {
      const metaHeader = req.headers["x-droplink-meta"];
      if (!metaHeader || typeof metaHeader !== "string") {
        return res.status(400).json({ status: "error", mensaje: "Metadatos de transferencia faltantes." });
      }

      let parsed;
      try {
        parsed = JSON.parse(Buffer.from(metaHeader, "base64").toString("utf-8"));
      } catch (_) {
        return res.status(400).json({ status: "error", mensaje: "Metadatos con formato inválido." });
      }

      const nombre = String(parsed.nombre || "").trim().slice(0, 255);
      const tipo = String(parsed.tipo || "application/octet-stream").trim().slice(0, 120);
      const tamano = Number(parsed.tamano);
      const descargasMax = Number.parseInt(parsed.descargas_max, 10);
      const duracion = VALID_DURATIONS.has(parsed.duracion) ? parsed.duracion : "24h";
      const password = typeof parsed.password === "string" ? parsed.password : "";

      if (!nombre) {
        return res.status(400).json({ status: "error", mensaje: "El nombre del archivo es obligatorio." });
      }
      if (!Number.isFinite(tamano) || tamano <= 0 || tamano > 4 * 1024 * 1024) {
        return res.status(400).json({ status: "error", mensaje: "Tamaño de archivo no válido (máximo 4 MB)." });
      }
      if (!Number.isInteger(descargasMax) || descargasMax < 1 || descargasMax > 100) {
        return res.status(400).json({ status: "error", mensaje: "El límite de descargas debe estar entre 1 y 100." });
      }

      const encryptedBytes = await readRawBody(req, 4 * 1024 * 1024 + 4096);
      if (encryptedBytes.length <= 12) {
        return res.status(400).json({ status: "error", mensaje: "Payload cifrado vacío o corrupto." });
      }

      const codigo = "dl-" + crypto.randomBytes(4).toString("hex");
      const now = new Date();
      const expiraDate = computeExpiration(duracion);

      let passwordSalt = null;
      let passwordHash = null;
      if (password.length > 0) {
        const hashed = hashPassword(password);
        passwordSalt = hashed.salt;
        passwordHash = hashed.hash;
      }

      const uploaded = await put(payloadPathname(codigo), encryptedBytes, {
        access: "private",
        allowOverwrite: true,
        addRandomSuffix: false,
        contentType: "application/octet-stream"
      });

      const meta = {
        codigo,
        nombre,
        tipo,
        tamano,
        descargas_max: descargasMax,
        descargas_hechas: 0,
        expira: formatSqlDate(expiraDate),
        expira_iso: expiraDate.toISOString(),
        estado: "activo",
        password_salt: passwordSalt,
        password_hash: passwordHash,
        payload_url: uploaded.url,
        fecha_creacion: formatSqlDate(now),
        fecha_creacion_iso: now.toISOString()
      };

      await writeMeta(meta);

      return res.status(201).json({
        status: "success",
        data: toPublicMeta(meta)
      });
    } catch (err) {
      const status = err.message && err.message.includes("4 MB") ? 413 : 500;
      return res.status(status).json({ status: "error", mensaje: err.message || "Error al guardar la transferencia." });
    }
  }

  res.setHeader("Allow", "GET, POST");
  return res.status(405).json({ status: "error", mensaje: "Método no permitido." });
}
