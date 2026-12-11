<?php
/**
 * API RESTful PHP + MySQL para DropLink (ejecución local XAMPP / servidor PHP)
 * Paridad completa con la API Serverless de Vercel:
 * - Aislamiento de sesión por dispositivo (cookie HttpOnly droplink_sid -> SHA-256 owner_hash)
 * - Sentencias preparadas PDO y transacciones atómicas en descarga
 * - Validación de contraseña con password_verify, expiración UTC por TTL y unlink() seguro
 */

declare(strict_types=1);

header("Content-Type: application/json; charset=UTF-8");
header("Cache-Control: no-store, no-cache, must-revalidate");
header("Pragma: no-cache");
header("Referrer-Policy: no-referrer");
header("X-Content-Type-Options: nosniff");
header("X-Frame-Options: DENY");

require_once "conexion.php";

const MAX_FILE_BYTES = 4 * 1024 * 1024;
const AES_GCM_OVERHEAD = 28;
const MAX_ENCRYPTED_BYTES = MAX_FILE_BYTES + AES_GCM_OVERHEAD;
const MAX_PASSWORD_LENGTH = 256;
const VALID_DURATIONS = [
    '15m' => 'PT15M',
    '1h'  => 'PT1H',
    '24h' => 'PT24H',
    '7d'  => 'P7D',
];

$uploadDir = __DIR__ . DIRECTORY_SEPARATOR . "uploads";
if (!is_dir($uploadDir)) {
    mkdir($uploadDir, 0750, true);
}
$htaccessPath = $uploadDir . DIRECTORY_SEPARATOR . ".htaccess";
if (!is_file($htaccessPath)) {
    @file_put_contents($htaccessPath, "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n");
}
$realUploadDir = realpath($uploadDir) ?: $uploadDir;

$action = $_GET['action'] ?? 'list';
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

function responderError(int $status, string $mensaje, array $extra = []): never {
    http_response_code($status);
    echo json_encode(array_merge(["status" => "error", "mensaje" => $mensaje], $extra), JSON_UNESCAPED_UNICODE);
    exit;
}

function esHttps(): bool {
    if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    $proto = strtolower(trim(explode(',', (string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? ''))[0]));
    return $proto === 'https';
}

function obtenerOwnerHash(): string {
    $sid = (string) ($_COOKIE['droplink_sid'] ?? '');
    if (!preg_match('/^[a-f0-9]{64}$/i', $sid)) {
        $sid = bin2hex(random_bytes(32));
        setcookie('droplink_sid', $sid, [
            'expires'  => time() + 2592000,
            'path'     => '/',
            'httponly' => true,
            'samesite' => 'Lax',
            'secure'   => esHttps(),
        ]);
    } else {
        $sid = strtolower($sid);
    }
    return hash('sha256', $sid);
}

function obtenerOwnerHashExistente(): ?string {
    $sid = (string) ($_COOKIE['droplink_sid'] ?? '');
    if (!preg_match('/^[a-f0-9]{64}$/i', $sid)) {
        return null;
    }
    return hash('sha256', strtolower($sid));
}

function normalizarCodigo(mixed $codigo): string {
    if (!is_string($codigo)) {
        return '';
    }
    return strtolower(trim($codigo));
}

function esCodigoValido(string $codigo): bool {
    return (bool) preg_match('/^dl-[a-f0-9]{6,16}$/', $codigo);
}

function sanitizarNombreArchivo(mixed $raw): string {
    if (!is_string($raw)) {
        return '';
    }
    $clean = preg_replace('/[\x00-\x1F\x7F]/', '', $raw) ?? '';
    $clean = str_replace('\\', '/', $clean);
    $pos = strrpos($clean, '/');
    if ($pos !== false) {
        $clean = substr($clean, $pos + 1);
    }
    $clean = trim(preg_replace('/\s+/', ' ', $clean) ?? '');
    $clean = substr($clean, 0, 255);
    if ($clean === '' || $clean === '.' || $clean === '..') {
        return '';
    }
    return $clean;
}

function sanitizarMime(mixed $raw, bool $rechazarControl = false): string {
    if ($raw === null || $raw === '') {
        return 'application/octet-stream';
    }
    if (!is_string($raw)) {
        responderError(400, 'Tipo MIME inválido.');
    }
    if ($rechazarControl && preg_match('/[\x00-\x1F\x7F]/', $raw)) {
        responderError(400, 'Tipo MIME contiene caracteres no permitidos.');
    }
    $trimmed = substr(trim($raw), 0, 120);
    if ($trimmed === '' || !preg_match('/^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}(?:\s*;\s*[a-z0-9-]+=[a-z0-9._-]+)*$/i', $trimmed)) {
        return 'application/octet-stream';
    }
    return $trimmed;
}

function leerJsonBody(): array {
    $raw = file_get_contents("php://input");
    if ($raw === false || trim($raw) === '') {
        return [];
    }
    if (strlen($raw) > 65536) {
        responderError(413, 'El cuerpo de la petición excede el límite permitido.');
    }
    $decoded = json_decode($raw, true);
    if (json_last_error() !== JSON_ERROR_NONE || !is_array($decoded) || array_is_list($decoded)) {
        responderError(400, 'Cuerpo JSON mal formado.');
    }
    return $decoded;
}

function rutaSeguraEnUploads(?string $ruta, string $realUploadDir): ?string {
    if (!$ruta) {
        return null;
    }
    $realFile = realpath($ruta);
    if ($realFile === false || !is_file($realFile)) {
        return null;
    }
    $prefix = rtrim($realUploadDir, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    if (!str_starts_with($realFile, $prefix)) {
        return null;
    }
    return $realFile;
}

function destruirArchivoFisico(?string $ruta, string $realUploadDir): void {
    $segura = rutaSeguraEnUploads($ruta, $realUploadDir);
    if ($segura !== null) {
        @unlink($segura);
    }
}

function formatearPublico(array $row): array {
    $expiraIso = null;
    if (!empty($row['expira'])) {
        try {
            $expiraIso = (new DateTimeImmutable($row['expira'], new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.000\Z');
        } catch (Throwable) {
            $expiraIso = null;
        }
    }
    return [
        "codigo"            => $row['codigo'],
        "nombre"            => $row['nombre'],
        "tipo"              => sanitizarMime($row['tipo'] ?? 'application/octet-stream'),
        "tamano"            => (int) $row['tamano'],
        "descargas_max"     => (int) $row['descargas_max'],
        "descargas_hechas"  => (int) $row['descargas_hechas'],
        "expira"            => $row['expira'],
        "expira_iso"        => $expiraIso,
        "estado"            => $row['estado'],
        "requiere_password" => (bool) $row['requiere_password'],
        "fecha_creacion"    => $row['fecha_creacion'] ?? null,
    ];
}

function depurarExpirados(PDO $pdo, string $realUploadDir): void {
    $stmt = $pdo->query("SELECT id, ruta_archivo FROM transferencias_efimeras WHERE estado = 'activo' AND fecha_expiracion <= UTC_TIMESTAMP()");
    $expirados = $stmt->fetchAll();
    if (!empty($expirados)) {
        $upd = $pdo->prepare("UPDATE transferencias_efimeras SET estado = 'expirado', ruta_archivo = NULL WHERE id = :id");
        foreach ($expirados as $row) {
            destruirArchivoFisico($row['ruta_archivo'], $realUploadDir);
            $upd->execute([':id' => $row['id']]);
        }
    }
}

try {
    depurarExpirados($pdo, $realUploadDir);

    switch ($action) {
        case 'list':
            if ($method !== 'GET') {
                header("Allow: GET");
                responderError(405, 'Método no permitido.');
            }

            if (array_key_exists('codigo', $_GET)) {
                $codigo = normalizarCodigo($_GET['codigo']);
                if (!esCodigoValido($codigo)) {
                    responderError(400, 'Código de transferencia inválido.');
                }
                $stmt = $pdo->prepare("SELECT codigo, nombre_archivo AS nombre, mime_type AS tipo, tamano_bytes AS tamano, descargas_max, descargas_hechas, fecha_expiracion AS expira, estado, (password_hash IS NOT NULL) AS requiere_password, fecha_creacion FROM transferencias_efimeras WHERE codigo = :codigo LIMIT 1");
                $stmt->execute([':codigo' => $codigo]);
                $item = $stmt->fetch();
                if (!$item) {
                    responderError(404, 'Transferencia no encontrada.');
                }
                echo json_encode(["status" => "success", "data" => formatearPublico($item)], JSON_UNESCAPED_UNICODE);
                break;
            }

            $ownerHash = obtenerOwnerHash();
            $stmt = $pdo->prepare("SELECT codigo, nombre_archivo AS nombre, mime_type AS tipo, tamano_bytes AS tamano, descargas_max, descargas_hechas, fecha_expiracion AS expira, estado, (password_hash IS NOT NULL) AS requiere_password, fecha_creacion FROM transferencias_efimeras WHERE owner_hash = :owner ORDER BY fecha_creacion DESC LIMIT 100");
            $stmt->execute([':owner' => $ownerHash]);
            $items = array_map('formatearPublico', $stmt->fetchAll());
            echo json_encode(["status" => "success", "data" => $items], JSON_UNESCAPED_UNICODE);
            break;

        case 'create':
            if ($method !== 'POST') {
                header("Allow: POST");
                responderError(405, 'Método no permitido.');
            }

            $metaHeader = (string) ($_SERVER['HTTP_X_DROPLINK_META'] ?? '');
            if ($metaHeader === '') {
                responderError(400, 'Metadatos de transferencia faltantes.');
            }
            if (strlen($metaHeader) > 4096) {
                responderError(400, 'Metadatos exceden el tamaño permitido.');
            }
            $decodedB64 = base64_decode(trim($metaHeader), true);
            if ($decodedB64 === false) {
                responderError(400, 'Metadatos con formato Base64 inválido.');
            }
            $data = json_decode($decodedB64, true);
            if (json_last_error() !== JSON_ERROR_NONE || !is_array($data) || array_is_list($data)) {
                responderError(400, 'Metadatos con formato JSON inválido.');
            }

            $nombre = sanitizarNombreArchivo($data['nombre'] ?? null);
            if ($nombre === '') {
                responderError(400, 'El nombre del archivo es obligatorio o inválido.');
            }

            $mime = sanitizarMime($data['tipo'] ?? null, true);

            $tamanoRaw = $data['tamano'] ?? null;
            if (!is_int($tamanoRaw) && !(is_string($tamanoRaw) && ctype_digit($tamanoRaw))) {
                responderError(400, 'Tamaño de archivo no válido (debe ser entre 1 byte y 4 MB).');
            }
            $tamano = (int) $tamanoRaw;
            if ($tamano <= 0 || $tamano > MAX_FILE_BYTES) {
                responderError(400, 'Tamaño de archivo no válido (debe ser entre 1 byte y 4 MB).');
            }

            $maxRaw = $data['descargas_max'] ?? null;
            if (!is_int($maxRaw) && !(is_string($maxRaw) && ctype_digit($maxRaw))) {
                responderError(400, 'El límite de descargas debe estar entre 1 y 100.');
            }
            $max = (int) $maxRaw;
            if ($max < 1 || $max > 100) {
                responderError(400, 'El límite de descargas debe estar entre 1 y 100.');
            }

            $dur = '24h';
            if (isset($data['duracion']) && $data['duracion'] !== '') {
                if (!is_string($data['duracion']) || !isset(VALID_DURATIONS[$data['duracion']])) {
                    responderError(400, 'Duración de expiración inválida (permitidas: 15m, 1h, 24h, 7d).');
                }
                $dur = $data['duracion'];
            }

            $password = '';
            if (array_key_exists('password', $data) && $data['password'] !== null) {
                if (!is_string($data['password'])) {
                    responderError(400, 'Formato de contraseña inválido.');
                }
                if (strlen($data['password']) > MAX_PASSWORD_LENGTH) {
                    responderError(400, 'La contraseña excede el límite de 256 caracteres.');
                }
                $password = $data['password'];
            }

            $rawBytes = file_get_contents("php://input");
            if ($rawBytes === false || strlen($rawBytes) <= AES_GCM_OVERHEAD) {
                responderError(400, 'Payload cifrado vacío o corrupto.');
            }
            if (strlen($rawBytes) > MAX_ENCRYPTED_BYTES) {
                responderError(413, 'El archivo excede el límite máximo permitido (4 MB).');
            }

            $codigo = 'dl-' . bin2hex(random_bytes(6));
            $nowUtc = new DateTimeImmutable('now', new DateTimeZone('UTC'));
            $expiraDt = $nowUtc->add(new DateInterval(VALID_DURATIONS[$dur]));
            $expira = $expiraDt->format('Y-m-d H:i:s');
            $expiraIso = $expiraDt->format('Y-m-d\TH:i:s.000\Z');
            $creacion = $nowUtc->format('Y-m-d H:i:s');
            $passHash = $password !== '' ? password_hash($password, PASSWORD_BCRYPT) : null;

            $rutaArchivo = $realUploadDir . DIRECTORY_SEPARATOR . $codigo . ".bin";
            if (file_put_contents($rutaArchivo, $rawBytes, LOCK_EX) === false) {
                responderError(500, 'Error al almacenar el archivo cifrado.');
            }

            $ownerHash = obtenerOwnerHash();
            try {
                $sql = "INSERT INTO transferencias_efimeras
                        (codigo, owner_hash, nombre_archivo, mime_type, tamano_bytes, descargas_max, descargas_hechas, password_hash, ruta_archivo, fecha_expiracion, estado)
                        VALUES (:codigo, :owner, :nombre, :mime, :tamano, :max_desc, 0, :pass, :ruta, :expira, 'activo')";
                $stmt = $pdo->prepare($sql);
                $stmt->execute([
                    ':codigo'   => $codigo,
                    ':owner'    => $ownerHash,
                    ':nombre'   => $nombre,
                    ':mime'     => $mime,
                    ':tamano'   => $tamano,
                    ':max_desc' => $max,
                    ':pass'     => $passHash,
                    ':ruta'     => $rutaArchivo,
                    ':expira'   => $expira,
                ]);
            } catch (Throwable $dbErr) {
                destruirArchivoFisico($rutaArchivo, $realUploadDir);
                throw $dbErr;
            }

            http_response_code(201);
            echo json_encode([
                "status" => "success",
                "data"   => [
                    "codigo"            => $codigo,
                    "nombre"            => $nombre,
                    "tipo"              => $mime,
                    "tamano"            => $tamano,
                    "descargas_max"     => $max,
                    "descargas_hechas"  => 0,
                    "expira"            => $expira,
                    "expira_iso"        => $expiraIso,
                    "estado"            => "activo",
                    "requiere_password" => ($passHash !== null),
                    "fecha_creacion"    => $creacion,
                ],
            ], JSON_UNESCAPED_UNICODE);
            break;

        case 'download':
            if ($method !== 'POST') {
                header("Allow: POST");
                responderError(405, 'Método no permitido.');
            }

            $data = leerJsonBody();
            $codigo = normalizarCodigo($data['codigo'] ?? '');
            if (!esCodigoValido($codigo)) {
                responderError(400, 'Código de transferencia inválido.');
            }
            if (array_key_exists('password', $data) && $data['password'] !== null && !is_string($data['password'])) {
                responderError(400, 'Formato de contraseña inválido.');
            }
            $password = (string) ($data['password'] ?? '');

            $pdo->beginTransaction();
            $stmt = $pdo->prepare("SELECT * FROM transferencias_efimeras WHERE codigo = :codigo LIMIT 1 FOR UPDATE");
            $stmt->execute([':codigo' => $codigo]);
            $trans = $stmt->fetch();

            if (!$trans) {
                $pdo->rollBack();
                responderError(404, 'Transferencia no encontrada.');
            }

            if ($trans['estado'] !== 'activo' || (int) $trans['descargas_hechas'] >= (int) $trans['descargas_max']) {
                $pdo->rollBack();
                responderError(410, "Este enlace ya no está disponible (estado: {$trans['estado']}).");
            }

            if (!empty($trans['password_hash'])) {
                if ($password === '' || strlen($password) > MAX_PASSWORD_LENGTH || !password_verify($password, $trans['password_hash'])) {
                    $pdo->rollBack();
                    responderError(401, 'Contraseña de acceso incorrecta.');
                }
            }

            $rutaSegura = rutaSeguraEnUploads($trans['ruta_archivo'] ?? null, $realUploadDir);
            if ($rutaSegura === null) {
                $upd = $pdo->prepare("UPDATE transferencias_efimeras SET estado = 'agotado', ruta_archivo = NULL WHERE id = :id");
                $upd->execute([':id' => $trans['id']]);
                $pdo->commit();
                responderError(410, 'El archivo cifrado ya fue destruido.');
            }

            $bytes = file_get_contents($rutaSegura);
            if ($bytes === false) {
                $pdo->rollBack();
                responderError(500, 'Error al leer el archivo cifrado.');
            }

            $nuevasDescargas = (int) $trans['descargas_hechas'] + 1;
            $agotado = $nuevasDescargas >= (int) $trans['descargas_max'];
            $nuevoEstado = $agotado ? 'agotado' : 'activo';

            $update = $pdo->prepare("UPDATE transferencias_efimeras SET descargas_hechas = :hechas, estado = :estado, ruta_archivo = :ruta WHERE id = :id");
            $update->execute([
                ':hechas' => $nuevasDescargas,
                ':estado' => $nuevoEstado,
                ':ruta'   => $agotado ? null : $rutaSegura,
                ':id'     => $trans['id'],
            ]);
            $pdo->commit();

            if ($agotado) {
                destruirArchivoFisico($rutaSegura, $realUploadDir);
            }

            $remaining = max(0, (int) $trans['descargas_max'] - $nuevasDescargas);
            $safeName = sanitizarNombreArchivo($trans['nombre_archivo']) ?: 'archivo.bin';
            $safeMime = sanitizarMime($trans['mime_type'] ?? 'application/octet-stream');

            header("Content-Type: application/octet-stream");
            header("Content-Length: " . strlen($bytes));
            header('Content-Disposition: attachment; filename="payload.bin"');
            header("X-DropLink-Filename: " . rawurlencode($safeName));
            header("X-DropLink-Mime: " . $safeMime);
            header("X-DropLink-Destroyed: " . ($agotado ? "true" : "false"));
            header("X-DropLink-Remaining: " . $remaining);
            echo $bytes;
            break;

        case 'revoke':
            if ($method !== 'POST') {
                header("Allow: POST");
                responderError(405, 'Método no permitido.');
            }

            $data = leerJsonBody();
            $codigo = normalizarCodigo($data['codigo'] ?? '');
            if (!esCodigoValido($codigo)) {
                responderError(400, 'Código de transferencia inválido.');
            }

            $stmt = $pdo->prepare("SELECT id, codigo, owner_hash, nombre_archivo AS nombre, mime_type AS tipo, tamano_bytes AS tamano, descargas_max, descargas_hechas, fecha_expiracion AS expira, estado, (password_hash IS NOT NULL) AS requiere_password, fecha_creacion, ruta_archivo FROM transferencias_efimeras WHERE codigo = :codigo LIMIT 1");
            $stmt->execute([':codigo' => $codigo]);
            $trans = $stmt->fetch();

            if (!$trans) {
                responderError(404, 'Transferencia no encontrada.');
            }

            $ownerHash = obtenerOwnerHashExistente();
            if ($ownerHash === null || empty($trans['owner_hash']) || !hash_equals($trans['owner_hash'], $ownerHash)) {
                responderError(403, 'No tienes permiso para revocar esta transferencia.');
            }

            if ($trans['estado'] === 'revocado') {
                destruirArchivoFisico($trans['ruta_archivo'], $realUploadDir);
                echo json_encode([
                    "status"  => "success",
                    "mensaje" => "El enlace ya había sido revocado previamente.",
                    "data"    => formatearPublico($trans),
                ], JSON_UNESCAPED_UNICODE);
                break;
            }

            if ($trans['estado'] !== 'activo') {
                destruirArchivoFisico($trans['ruta_archivo'], $realUploadDir);
                responderError(409, "Esta transferencia ya no está activa (estado: {$trans['estado']}).", [
                    "data" => formatearPublico($trans),
                ]);
            }

            $upd = $pdo->prepare("UPDATE transferencias_efimeras SET estado = 'revocado', ruta_archivo = NULL WHERE id = :id");
            $upd->execute([':id' => $trans['id']]);
            destruirArchivoFisico($trans['ruta_archivo'], $realUploadDir);

            $trans['estado'] = 'revocado';
            echo json_encode([
                "status"  => "success",
                "mensaje" => "Enlace revocado y archivo cifrado destruido permanentemente.",
                "data"    => formatearPublico($trans),
            ], JSON_UNESCAPED_UNICODE);
            break;

        default:
            responderError(400, 'Acción no reconocida.');
    }
} catch (Throwable $e) {
    if (isset($pdo) && $pdo instanceof PDO && $pdo->inTransaction()) {
        $pdo->rollBack();
    }
    responderError(500, 'Error interno del servidor.');
}
