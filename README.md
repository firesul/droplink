# DropLink

> **Plataforma Web de Transferencia Efimera y Cifrado Zero-Knowledge**  
> Cifrado simetrico en cliente con **AES-GCM de 256 bits**, autodestruccion por cuota o tiempo, y persistencia transaccional en MySQL.

[![Despliegue en Vercel](https://img.shields.io/badge/Demo-Vercel%20Live-black?style=flat&logo=vercel)](https://e1u4-avance-proyecto.vercel.app)
[![Cifrado](https://img.shields.io/badge/Seguridad-AES--GCM%20256--bit-blue?style=flat)](https://developer.mozilla.org/es/docs/Web/API/SubtleCrypto)
[![Licencia](https://img.shields.io/badge/Licencia-MIT-green?style=flat)](LICENSE)

---

## Captura de Pantalla del Sistema

![Panel Principal de DropLink](captura_e1u4_interfaz.png)

*Figura 1: Interfaz web principal de DropLink mostrando el area de carga con drag and drop, selectores de autodestruccion y la tabla reactiva de transferencias activas.*

---

## Descripcion General

DropLink es una plataforma web desarrollada para la transferencia segura y confidencial de archivos sensibles. El sistema opera bajo la premisa de **conocimiento cero (Zero-Knowledge)**: los archivos se cifran directamente en el navegador del remitente utilizando la **Web Crypto API** antes de cualquier envio, y la clave criptografica viaja exclusivamente en el fragmento de la URL (`#token=...`), el cual jamas es transmitido al servidor por especificacion del protocolo HTTP.

El ciclo de vida del archivo esta regido por politicas estrictas de **autodestruccion**:
1. **Limite de accesos:** El archivo se vuelve inaccesible y se destruye tras alcanzarse la cantidad fijada de descargas (por defecto, acceso unico).
2. **Tiempo de expiracion (TTL):** Ventana de vigencia programable (15 minutos, 1 hora, 24 horas o 7 dias).
3. **Revocacion manual inmediata:** El emisor puede cancelar y triturar el enlace en cualquier momento desde su panel de control.

---

## Demostracion en Vivo

Puedes probar la version en produccion directamente en:  
**https://e1u4-avance-proyecto.vercel.app**

---

## Caracteristicas Principales

* **Cifrado en Cliente (Web Crypto API):** Generacion de claves criptograficas seguras y cifrado en memoria mediante el algoritmo AES-GCM de 256 bits.
* **Privacidad Zero-Knowledge:** La llave de descifrado permanece en el cliente receptor. El servidor nunca conoce el contenido en claro de los archivos.
* **Politicas de Autodestruccion Granular:** Reglas configurables de acceso unico, conteo de descargas restantes y revocacion instantanea.
* **Compatibilidad Movil y Desktop (IndexedDB):** Almacenamiento local de objetos binarios reales mediante IndexedDB, garantizando que imagenes, documentos y archivos comprimidos se descarguen integros y sin danos en navegadores de iOS, Android y escritorio.
* **Copiado Rapido de Enlaces:** Boton de copiado directo al portapapeles en la tabla de transferencias activas con retroalimentacion visual de 150 ms.
* **Backend Seguro con Sentencias Preparadas:** Implementacion en PHP con PDO para prevenir vulnerabilidades de inyeccion SQL (SQLi).
* **Diseno Limpio (Unslop UI):** Interfaz sobria en tonos neutros oscuros (`#090d16`, `#111827`), bordes hairline (`#1f2937`), tipografia monoespaciada para codigos y cero elementos superfluos.

---

## Interfaz de Descarga y Descifrado

![Modal de Descarga y Descifrado](captura_e1u4_modal.png)

*Figura 2: Ventana modal de confirmacion de descarga y validacion de contrasena previa al descifrado en cliente.*

---

## Flujo de Arquitectura (End-to-End)

```mermaid
sequenceDiagram
    autonumber
    actor Emisor as Emisor (Navegador)
    participant Crypto as Web Crypto API
    participant DB as MySQL (droplink_db)
    actor Receptor as Receptor (Navegador)

    Emisor->>Crypto: Selecciona archivo + Genera clave AES-GCM (256 bits)
    Crypto->>Crypto: Cifra archivo en memoria del cliente
    Emisor->>DB: INSERT metadatos (token, expira, descargas_max, hash_pass)
    Emisor->>Emisor: Construye enlace seguro (#token=dl-xxxx)
    Emisor->>Receptor: Comparte enlace unico
    Receptor->>DB: SELECT valida estado == 'activo' y descargas < max
    Receptor->>Crypto: Descifra archivo en memoria con el token de la URL
    DB->>DB: UPDATE incrementa descargas (+1)
    Note over DB: Si descargas >= max -> estado = 'agotado' y archivo destruido
    Receptor->>Receptor: Guarda archivo original descifrado
```

---

## Esquema de la Base de Datos

La base de datos relacional `droplink_db` cuenta con motor transaccional **InnoDB** y cotejo `utf8mb4_unicode_ci`:

```sql
CREATE DATABASE IF NOT EXISTS droplink_db
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE droplink_db;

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
```

---

## Especificacion de la API (Backend PHP)

El backend expone endpoints RESTful con respuestas JSON:

| Metodo | Endpoint | Accion | Descripcion |
| :--- | :--- | :--- | :--- |
| `GET` | `/api.php?action=list` | Consulta | Retorna las transferencias ordenadas por fecha de creacion descendente. |
| `POST` | `/api.php?action=create` | Escritura | Registra una nueva transferencia efimera con sus politicas de expiracion. |
| `POST` | `/api.php?action=download` | Transaccion | Valida el token, descuenta una descarga y autodestruye si llega al limite. |
| `POST` | `/api.php?action=revoke` | Modificacion | Invalida y marca el enlace como revocado de forma permanente. |

---

## Instalacion y Despliegue Local

### Requisitos Previos
* Servidor Web (Apache / Nginx / XAMPP)
* PHP 7.4 o superior con extension `pdo_mysql` habilitada
* MySQL 5.7+ o MariaDB 10.3+

### Pasos
1. **Clonar el repositorio:**
   ```bash
   git clone https://github.com/firesul/droplink.git
   cd droplink
   ```

2. **Importar la base de datos:**
   ```bash
   mysql -u root -p < schema_proyecto.sql
   ```

3. **Configurar la conexion (`conexion.php`):**
   ```php
   $host = "localhost";
   $db   = "droplink_db";
   $user = "tu_usuario";
   $pass = "tu_contrasena";
   ```

4. **Iniciar el servidor local:**
   * Si usas XAMPP, coloca los archivos en `htdocs/droplink`.
   * O ejecuta el servidor de desarrollo de PHP:
     ```bash
     php -S localhost:8000
     ```
   * Abre tu navegador en `http://localhost:8000`.

---

## Informacion Academica

* **Institucion:** Instituto Tecnologico de Ensenada (TecNM)
* **Carrera:** Ingenieria en Sistemas Computacionales
* **Asignatura:** Programacion Web (AEB-1055)
* **Unidad:** Unidad 4 — Programacion del Lado del Servidor (Conexion a Datos)
* **Estudiante:** Carlos Saul Fuentes Alor (No. Control: `24760489`)
* **Docente:** Juan Antonio Macklish Galarza
* **Periodo:** Semestre 2026-2 (Grupo 5SB)

---

## Licencia

Este proyecto se distribuye bajo la licencia **MIT**. Consulta el archivo `LICENSE` para mayores detalles.
