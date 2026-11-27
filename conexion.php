<?php
/**
 * Conexión segura a la Base de Datos DropLink (PDO / MySQL)
 * Alumno: Carlos Saúl Fuentes Alor (24760489)
 */

$host = "localhost";
$db   = "droplink_db";
$user = "root";
$pass = "";
$charset = "utf8mb4";

$dsn = "mysql:host=$host;dbname=$db;charset=$charset";
$options = [
    PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES   => false,
];

try {
    $pdo = new PDO($dsn, $user, $pass, $options);
} catch (PDOException $e) {
    http_response_code(500);
    echo json_encode(["error" => "Error de conexión a la base de datos", "detalle" => $e->getMessage()]);
    exit;
}
