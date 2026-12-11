<?php
/**
 * API RESTful PHP + MySQL para DropLink (ejecución local XAMPP / servidor PHP)
 * Implementa sentencias preparadas PDO, validación de contraseña con password_verify,
 * expiración por TTL y destrucción física de archivos cifrados mediante unlink().
 */

header("Content-Type: application/json; charset=UTF-8");
require_once "conexion.php";

$uploadDir = __DIR__ . DIRECTORY_SEPARATOR . "uploads";
if (!is_dir($uploadDir)) {
    mkdir($uploadDir, 0750, true);
}

$action = $_GET['action'] ?? 'list';

function destruirArchivoFisico(?string $ruta): void {
    if ($ruta && is_file($ruta)) {
        @unlink($ruta);
    }
}

function depurarExpirados(PDO $pdo): void {
    $stmt = $pdo->query("SELECT id, ruta_archivo FROM transferencias_efimeras WHERE estado = 'activo' AND fecha_expiracion <= NOW()");
    $expirados = $stmt->fetchAll();
    if (!empty($expirados)) {
        $upd = $pdo->prepare("UPDATE transferencias_efimeras SET estado = 'expirado', ruta_archivo = NULL WHERE id = :id");
        foreach ($expirados as $row) {
            destruirArchivoFisico($row['ruta_archivo']);
            $upd->execute([':id' => $row['id']]);
        }
    }
}

try {
    depurarExpirados($pdo);

    switch ($action) {
        case 'list':
            $codigo = $_GET['codigo'] ?? '';
            if ($codigo !== '') {
                $stmt = $pdo->prepare("SELECT id, codigo, nombre_archivo AS nombre, mime_type AS tipo, tamano_bytes AS tamano, descargas_max, descargas_hechas, fecha_expiracion AS expira, estado, (password_hash IS NOT NULL) AS requiere_password, fecha_creacion FROM transferencias_efimeras WHERE codigo = :codigo LIMIT 1");
                $stmt->execute([':codigo' => $codigo]);
                $item = $stmt->fetch();
                if (!$item) {
                    http_response_code(404);
                    echo json_encode(["status" => "error", "mensaje" => "Transferencia no encontrada."]);
                    exit;
                }
                $item['requiere_password'] = (bool) $item['requiere_password'];
                echo json_encode(["status" => "success", "data" => $item]);
                break;
            }

            $stmt = $pdo->query("SELECT id, codigo, nombre_archivo AS nombre, mime_type AS tipo, tamano_bytes AS tamano, descargas_max, descargas_hechas, fecha_expiracion AS expira, estado, (password_hash IS NOT NULL) AS requiere_password, fecha_creacion FROM transferencias_efimeras ORDER BY fecha_creacion DESC LIMIT 100");
            $items = $stmt->fetchAll();
            foreach ($items as &$it) {
                $it['requiere_password'] = (bool) $it['requiere_password'];
            }
            echo json_encode(["status" => "success", "data" => $items]);
            break;

        case 'create':
            $metaHeader = $_SERVER['HTTP_X_DROPLINK_META'] ?? '';
            $data = $metaHeader ? json_decode(base64_decode($metaHeader), true) : json_decode(file_get_contents("php://input"), true);

            if (!$data || empty($data['nombre'])) {
                http_response_code(400);
                echo json_encode(["status" => "error", "mensaje" => "Datos incompletos."]);
                exit;
            }

            $codigo = 'dl-' . bin2hex(random_bytes(4));
            $nombre = substr(trim($data['nombre']), 0, 255);
            $mime   = substr(trim($data['tipo'] ?? 'application/octet-stream'), 0, 120);
            $tamano = max(1, intval($data['tamano'] ?? 0));
            $max    = max(1, min(100, intval($data['descargas_max'] ?? 1)));
            $dur    = $data['duracion'] ?? '24h';

            $dt = new DateTimeImmutable('now');
            $intervalMap = ['15m' => 'PT15M', '1h' => 'PT1H', '24h' => 'PT24H', '7d' => 'P7D'];
            $expira = $dt->add(new DateInterval($intervalMap[$dur] ?? 'PT24H'))->format('Y-m-d H:i:s');
            $passHash = !empty($data['password']) ? password_hash($data['password'], PASSWORD_BCRYPT) : null;

            $rutaArchivo = null;
            if ($metaHeader) {
                $rawBytes = file_get_contents("php://input");
                if (strlen($rawBytes) <= 12) {
                    http_response_code(400);
                    echo json_encode(["status" => "error", "mensaje" => "Payload cifrado vacío."]);
                    exit;
                }
                $rutaArchivo = $uploadDir . DIRECTORY_SEPARATOR . $codigo . ".bin";
                file_put_contents($rutaArchivo, $rawBytes);
            }

            $sql = "INSERT INTO transferencias_efimeras
                    (codigo, nombre_archivo, mime_type, tamano_bytes, descargas_max, descargas_hechas, password_hash, ruta_archivo, fecha_expiracion, estado)
                    VALUES (:codigo, :nombre, :mime, :tamano, :max_desc, 0, :pass, :ruta, :expira, 'activo')";
            $stmt = $pdo->prepare($sql);
            $stmt->execute([
                ':codigo'   => $codigo,
                ':nombre'   => $nombre,
                ':mime'     => $mime,
                ':tamano'   => $tamano,
                ':max_desc' => $max,
                ':pass'     => $passHash,
                ':ruta'     => $rutaArchivo,
                ':expira'   => $expira
            ]);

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
                    "estado"            => "activo",
                    "requiere_password" => ($passHash !== null)
                ]
            ]);
            break;

        case 'download':
            $data = json_decode(file_get_contents("php://input"), true);
            $codigo = trim($data['codigo'] ?? '');
            $password = $data['password'] ?? '';

            $stmt = $pdo->prepare("SELECT * FROM transferencias_efimeras WHERE codigo = :codigo LIMIT 1");
            $stmt->execute([':codigo' => $codigo]);
            $trans = $stmt->fetch();

            if (!$trans || $trans['estado'] !== 'activo') {
                http_response_code(410);
                echo json_encode(["status" => "error", "mensaje" => "Enlace no disponible o autodestruido."]);
                exit;
            }

            if (!empty($trans['password_hash']) && !password_verify($password, $trans['password_hash'])) {
                http_response_code(401);
                echo json_encode(["status" => "error", "mensaje" => "Contraseña de acceso incorrecta."]);
                exit;
            }

            if (empty($trans['ruta_archivo']) || !is_file($trans['ruta_archivo'])) {
                http_response_code(410);
                echo json_encode(["status" => "error", "mensaje" => "El archivo cifrado ya fue destruido."]);
                exit;
            }

            $bytes = file_get_contents($trans['ruta_archivo']);
            $nuevasDescargas = intval($trans['descargas_hechas']) + 1;
            $agotado = $nuevasDescargas >= intval($trans['descargas_max']);
            $nuevoEstado = $agotado ? 'agotado' : 'activo';

            if ($agotado) {
                destruirArchivoFisico($trans['ruta_archivo']);
            }

            $update = $pdo->prepare("UPDATE transferencias_efimeras SET descargas_hechas = :hechas, estado = :estado, ruta_archivo = :ruta WHERE id = :id");
            $update->execute([
                ':hechas' => $nuevasDescargas,
                ':estado' => $nuevoEstado,
                ':ruta'   => $agotado ? null : $trans['ruta_archivo'],
                ':id'     => $trans['id']
            ]);

            header("Content-Type: application/octet-stream");
            header("X-DropLink-Filename: " . rawurlencode($trans['nombre_archivo']));
            header("X-DropLink-Mime: " . $trans['mime_type']);
            header("X-DropLink-Destroyed: " . ($agotado ? "true" : "false"));
            echo $bytes;
            break;

        case 'revoke':
            $data = json_decode(file_get_contents("php://input"), true);
            $codigo = trim($data['codigo'] ?? '');

            $stmt = $pdo->prepare("SELECT id, ruta_archivo FROM transferencias_efimeras WHERE codigo = :codigo LIMIT 1");
            $stmt->execute([':codigo' => $codigo]);
            $trans = $stmt->fetch();

            if (!$trans) {
                http_response_code(404);
                echo json_encode(["status" => "error", "mensaje" => "Transferencia no encontrada."]);
                exit;
            }

            destruirArchivoFisico($trans['ruta_archivo']);
            $upd = $pdo->prepare("UPDATE transferencias_efimeras SET estado = 'revocado', ruta_archivo = NULL WHERE id = :id");
            $upd->execute([':id' => $trans['id']]);

            echo json_encode(["status" => "success", "mensaje" => "Enlace revocado y archivo eliminado."]);
            break;

        default:
            http_response_code(400);
            echo json_encode(["status" => "error", "mensaje" => "Acción no reconocida."]);
    }
} catch (PDOException $e) {
    http_response_code(500);
    echo json_encode(["status" => "error", "mensaje" => "Error interno del servidor."]);
}
