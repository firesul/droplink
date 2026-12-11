-- ============================================================
-- SCRIPT SQL: BASE DE DATOS DROPLINK (PROYECTO FINAL)
-- Alumno: Carlos Saúl Fuentes Alor • No. Control: 24760489
-- Asignatura: Programación Web (AEB-1055)
-- ============================================================

CREATE DATABASE IF NOT EXISTS droplink_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE droplink_db;

CREATE TABLE IF NOT EXISTS transferencias_efimeras (
  id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  codigo VARCHAR(32) NOT NULL UNIQUE,
  owner_hash CHAR(64) NOT NULL,
  nombre_archivo VARCHAR(255) NOT NULL,
  mime_type VARCHAR(120) NOT NULL DEFAULT 'application/octet-stream',
  tamano_bytes BIGINT UNSIGNED NOT NULL,
  descargas_max INT UNSIGNED NOT NULL DEFAULT 1,
  descargas_hechas INT UNSIGNED NOT NULL DEFAULT 0,
  password_hash VARCHAR(255) NULL,
  ruta_archivo VARCHAR(255) NULL,
  fecha_expiracion DATETIME NOT NULL,
  estado ENUM('activo', 'agotado', 'revocado', 'expirado') NOT NULL DEFAULT 'activo',
  fecha_creacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_owner_fecha (owner_hash, fecha_creacion),
  INDEX idx_estado_expira (estado, fecha_expiracion)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
