<?php
/**
 * Conexión segura a MySQL mediante PDO y variables de entorno
 * Proyecto Final: DropLink (Programación Web AEB-1055)
 * Alumno: Carlos Saúl Fuentes Alor (24760489)
 */

declare(strict_types=1);

$host    = getenv('DB_HOST') ?: 'localhost';
$dbname  = getenv('DB_NAME') ?: 'droplink_db';
$user    = getenv('DB_USER') ?: 'root';
$pass    = getenv('DB_PASS') !== false ? getenv('DB_PASS') : '';
$charset = 'utf8mb4';

$dsn = "mysql:host=$host;dbname=$dbname;charset=$charset";
$options = [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES   => false,
];

try {
    $pdo = new PDO($dsn, $user, $pass, $options);
} catch (PDOException $e) {
    http_response_code(500);
    header('Content-Type: application/json; charset=UTF-8');
    header('Cache-Control: no-store');
    echo json_encode([
        'status'  => 'error',
        'mensaje' => 'Error de conexión con la base de datos.'
    ], JSON_UNESCAPED_UNICODE);
    exit;
}
