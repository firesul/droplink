<?php
/**
 * API RESTful para DropLink: Operaciones CRUD con Sentencias Preparadas
 * Alumno: Carlos Saúl Fuentes Alor (24760489)
 */

header("Content-Type: application/json; charset=UTF-8");
require_once "conexion.php";

$action = $_GET['action'] ?? 'list';

try {
    switch ($action) {
        // 1. CONSULTA DE TRANSFERENCIAS (SELECT)
        case 'list':
            $stmt = $pdo->query("SELECT id, codigo, nombre_archivo, mime_type, tamano_bytes, descargas_max, descargas_hechas, fecha_expiracion, estado, fecha_creacion FROM transferencias_efimeras ORDER BY fecha_creacion DESC");
            $items = $stmt->fetchAll();
            echo json_encode(["status" => "success", "data" => $items]);
            break;

        // 2. REGISTRO DE NUEVA TRANSFERENCIA (INSERT)
        case 'create':
            $data = json_decode(file_get_contents("php://input"), true);
            if (!$data || empty($data['nombre_archivo']) || empty($data['codigo'])) {
                http_response_code(400);
                echo json_encode(["status" => "error", "mensaje" => "Datos incompletos"]);
                exit;
            }

            $codigo = $data['codigo'];
            $nombre = trim($data['nombre_archivo']);
            $mime   = $data['mime_type'] ?? 'application/octet-stream';
            $tamano = intval($data['tamano_bytes']);
            $max    = max(1, intval($data['descargas_max'] ?? 1));
            $expira = $data['fecha_expiracion'];
            $passHash = !empty($data['password']) ? password_hash($data['password'], PASSWORD_BCRYPT) : null;

            $sql = "INSERT INTO transferencias_efimeras 
                    (codigo, nombre_archivo, mime_type, tamano_bytes, descargas_max, descargas_hechas, password_hash, fecha_expiracion, estado)
                    VALUES (:codigo, :nombre, :mime, :tamano, :max_desc, 0, :pass, :expira, 'activo')";
            $stmt = $pdo->prepare($sql);
            $stmt->execute([
                ':codigo' => $codigo,
                ':nombre' => $nombre,
                ':mime'   => $mime,
                ':tamano' => $tamano,
                ':max_desc' => $max,
                ':pass'   => $passHash,
                ':expira' => $expira
            ]);

            echo json_encode(["status" => "success", "mensaje" => "Transferencia creada correctamente", "codigo" => $codigo]);
            break;

        // 3. DESCARGA Y AUTODESTRUCCIÓN (UPDATE)
        case 'download':
            $data = json_decode(file_get_contents("php://input"), true);
            $codigo = $data['codigo'] ?? '';

            $stmt = $pdo->prepare("SELECT * FROM transferencias_efimeras WHERE codigo = :codigo LIMIT 1");
            $stmt->execute([':codigo' => $codigo]);
            $trans = $stmt->fetch();

            if (!$trans || $trans['estado'] !== 'activo') {
                http_response_code(404);
                echo json_encode(["status" => "error", "mensaje" => "Enlace no disponible o autodestruido"]);
                exit;
            }

            $nuevasDescargas = $trans['descargas_hechas'] + 1;
            $nuevoEstado = ($nuevasDescargas >= $trans['descargas_max']) ? 'agotado' : 'activo';

            $update = $pdo->prepare("UPDATE transferencias_efimeras SET descargas_hechas = :hechas, estado = :estado WHERE id = :id");
            $update->execute([
                ':hechas' => $nuevasDescargas,
                ':estado' => $nuevoEstado,
                ':id'     => $trans['id']
            ]);

            echo json_encode([
                "status" => "success", 
                "mensaje" => "Descarga validada", 
                "autodestruido" => ($nuevoEstado === 'agotado')
            ]);
            break;

        // 4. REVOCACIÓN INMEDIATA
        case 'revoke':
            $data = json_decode(file_get_contents("php://input"), true);
            $id = intval($data['id'] ?? 0);

            $stmt = $pdo->prepare("UPDATE transferencias_efimeras SET estado = 'revocado' WHERE id = :id");
            $stmt->execute([':id' => $id]);

            echo json_encode(["status" => "success", "mensaje" => "Enlace revocado"]);
            break;

        default:
            http_response_code(400);
            echo json_encode(["status" => "error", "mensaje" => "Acción no reconocida"]);
            break;
    }
} catch (Exception $e) {
    http_response_code(500);
    echo json_encode(["status" => "error", "mensaje" => $e->getMessage()]);
}
