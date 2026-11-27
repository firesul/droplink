-- ============================================================
-- SCRIPT SQL: BASE DE DATOS DROPLINK (PROYECTO INTEGRADOR U4)
-- Alumno: Carlos Saúl Fuentes Alor • No. Control: 24760489
-- Asignatura: Programación Web (AEB-1055)
-- ============================================================

CREATE DATABASE IF NOT EXISTS droplink_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE droplink_db;

-- Tabla principal de transferencias efímeras
CREATE TABLE IF NOT EXISTS transferencias_efimeras (
  id INT AUTO_INCREMENT PRIMARY KEY,
  codigo VARCHAR(32) NOT NULL UNIQUE,
  nombre_archivo VARCHAR(255) NOT NULL,
  mime_type VARCHAR(100) NOT NULL DEFAULT 'application/octet-stream',
  tamano_bytes BIGINT NOT NULL,
  descargas_max INT NOT NULL DEFAULT 1,
  descargas_hechas INT NOT NULL DEFAULT 0,
  password_hash VARCHAR(255) NULL,
  fecha_expiracion DATETIME NOT NULL,
  estado ENUM('activo', 'agotado', 'revocado') NOT NULL DEFAULT 'activo',
  fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_codigo (codigo),
  INDEX idx_estado_expira (estado, fecha_expiracion)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- Registros semilla de prueba inicial
INSERT INTO transferencias_efimeras 
  (codigo, nombre_archivo, mime_type, tamano_bytes, descargas_max, descargas_hechas, password_hash, fecha_expiracion, estado)
VALUES
  ('dl-9a4f21', 'reporte_financiero_q3.pdf', 'application/pdf', 1845200, 1, 0, '$2y$10$e8wF...demo', DATE_ADD(NOW(), INTERVAL 24 HOUR), 'activo'),
  ('dl-bc7812', 'credenciales_api_produccion.env', 'text/plain', 2450, 3, 1, NULL, DATE_ADD(NOW(), INTERVAL 12 HOUR), 'activo'),
  ('dl-3e1109', 'certificado_ssl_wildcard.key', 'application/x-pem-file', 3240, 1, 1, '$2y$10$k1M2...token', DATE_SUB(NOW(), INTERVAL 1 HOUR), 'agotado');
