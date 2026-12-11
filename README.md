# DropLink

> **Plataforma Web de Transferencia Efimera y Cifrado Zero-Knowledge**  
> Cifrado autenticado en cliente con **Web Crypto API (AES-GCM 256 bits)**, almacenamiento privado en la nube (**Vercel Blob**), autodestruccion fisica por cuota o tiempo y soporte de respaldo en **PHP + MySQL**.

[![Demo en Vercel](https://img.shields.io/badge/Demo-Vercel%20Live-black?style=flat&logo=vercel)](https://e1u4-avance-proyecto.vercel.app)
[![Cifrado](https://img.shields.io/badge/Seguridad-AES--GCM%20256--bit-blue?style=flat)](https://developer.mozilla.org/es/docs/Web/API/SubtleCrypto)
[![Almacenamiento](https://img.shields.io/badge/Cloud-Vercel%20Blob%20Private-111827?style=flat)](https://vercel.com/docs/storage/vercel-blob)

---

## Demostracion en Produccion

* **Aplicacion en vivo:** https://e1u4-avance-proyecto.vercel.app
* **Repositorio:** https://github.com/firesul/droplink

---

## Capturas del Sistema en Produccion

### 1. Panel principal de envio y gestion
![Panel Principal de DropLink](captura_e1u4_interfaz.png)

### 2. Vista de receptor desde enlace compartido (con validacion de contrasena en servidor)
![Vista de Receptor](captura_droplink_receptor.png)

### 3. Autodestruccion tras agotar el limite de descargas
![Enlace Autodestruido](captura_droplink_destruido.png)

---

## Como Funciona (Arquitectura Zero-Knowledge Real)

1. **Cifrado en cliente (Unidad 3):** Al seleccionar un archivo (hasta 4 MB), el navegador genera una llave aleatoria de 256 bits (`crypto.subtle.generateKey`) y un vector de inicializacion (IV) de 12 bytes (`crypto.getRandomValues`). El archivo se cifra en memoria con `AES-GCM` antes de salir del dispositivo.
2. **Separacion de clave (Zero-Knowledge):** La llave exportada en Base64URL se inserta unicamente en el fragmento de la URL (`?t=dl-xxxxxxxx#k=<llave>`). Por especificacion HTTP, el fragmento `#k=...` nunca se transmite al servidor.
3. **Backend serverless, aislamiento de sesion y almacenamiento privado (Unidades 4 y 5):** El payload binario cifrado (`IV + ciphertext`) y los metadatos se almacenan en **Vercel Blob (`--access private`, `useCache: false`)** mediante funciones serverless (`/api/transfers`, `/api/download`, `/api/revoke`) autenticadas con la variable de entorno `BLOB_READ_WRITE_TOKEN`. Cada dispositivo recibe una cookie de sesion `HttpOnly; SameSite=Lax; Secure` (`droplink_sid`) cuyo hash SHA-256 (`owner_hash`) aisla las transferencias por dispositivo. Las contrasenas opcionales se almacenan con hash `scrypt` + salt y se validan en el servidor con `crypto.timingSafeEqual`.
4. **Descifrado en el receptor, concurrencia ETag y autodestruccion fisica:** Cuando cualquier dispositivo abre el enlace compartido, el servidor verifica vigencia, descargas restantes y contrasena, actualiza el contador de descargas con control de concurrencia optimista mediante **ETag (`ifMatch`)** para evitar condiciones de carrera en descargas simultaneas y, al alcanzarse el limite (o al revocar/expirar), elimina fisicamente el objeto binario de la nube mediante `del()`. El navegador del receptor descifra el archivo en memoria y entrega el original intacto byte a byte.
5. **Cabeceras de seguridad y control de acceso:** `vercel.json` y los endpoints `/api/*` aplican `Referrer-Policy: no-referrer` (evitando fuga de URLs o fragmentos), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Strict-Transport-Security` y `Cache-Control: no-store`. La revocacion (`POST /api/revoke`) valida la propiedad mediante `owner_hash` en tiempo constante y responde `403 Forbidden` a terceros no propietarios.

```mermaid
sequenceDiagram
    autonumber
    actor Emisor as Emisor (Navegador)
    participant Crypto as Web Crypto API (AES-GCM 256)
    participant API as Backend API (/api/*)
    participant Blob as Vercel Blob (Privado)
    actor Receptor as Receptor (Otro Dispositivo)

    Emisor->>Crypto: Genera clave 256-bit + IV 12B y cifra archivo
    Emisor->>API: POST /api/transfers (metadatos + bytes cifrados)
    API->>Blob: put(payloads/codigo.bin, access: private)
    API-->>Emisor: 201 Created (codigo dl-xxxxxxxx)
    Emisor->>Receptor: Comparte enlace ?t=dl-xxxxxxxx#k=<llave>
    Receptor->>API: GET /api/transfers?codigo=dl-xxxxxxxx
    Receptor->>API: POST /api/download (codigo + password)
    API->>API: Valida estado, TTL y hash scrypt en servidor
    API->>Blob: get(payloads/codigo.bin)
    API->>Blob: Si descargas >= max -> del() fisico
    API-->>Receptor: 200 OK (bytes cifrados)
    Receptor->>Crypto: Descifra en memoria con #k=<llave>
    Receptor->>Receptor: Descarga archivo original integro
```

---

## Especificacion de la API REST

| Metodo | Endpoint | Descripcion |
| :--- | :--- | :--- |
| `GET` | `/api/transfers` | Lista unicamente las transferencias del dispositivo actual (aisladas mediante cookie `HttpOnly` `droplink_sid` -> `owner_hash`) y aplica expiracion automatica por TTL. |
| `GET` | `/api/transfers?codigo=dl-xxxx` | Obtiene los metadatos publicos de una transferencia especifica para cualquier receptor con el enlace exacto. |
| `POST` | `/api/transfers` | Recibe metadatos validados en `X-DropLink-Meta` (Base64 JSON), vincula `owner_hash` y almacena el binario cifrado (`application/octet-stream`, maximo 4 MB). |
| `POST` | `/api/download` | Valida estado, expiracion y contrasena (`scrypt`), actualiza la cuota con control optimista ETag (`ifMatch`), devuelve los bytes cifrados y destruye el payload al llegar al limite. |
| `POST` | `/api/revoke` | Verifica propiedad mediante `owner_hash` (`403 Forbidden` si no es propietario), marca la transferencia como `revocado` y elimina fisicamente el archivo cifrado de la nube. |

---

## Soporte Local con PHP y MySQL (XAMPP)

El repositorio incluye ademas la implementacion equivalente en PHP + MySQL con sentencias preparadas PDO, variables de entorno (`DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASS`), `password_verify()` y borrado fisico con `unlink()`:

* `schema_proyecto.sql` — Esquema relacional `droplink_db` / tabla `transferencias_efimeras`.
* `conexion.php` — Conexion PDO segura sin credenciales fijas en codigo.
* `api.php` — Endpoints RESTful equivalentes para servidor Apache/PHP.

---

## Configuracion y Despliegue

### Despliegue en Vercel (Produccion)
1. Instalar dependencias:
   ```bash
   npm install
   ```
2. Crear y vincular un Blob Store privado en Vercel (genera automaticamente `BLOB_READ_WRITE_TOKEN` como variable de entorno):
   ```bash
   npx vercel blob create-store droplink-store --access private --yes
   ```
3. Desplegar a produccion:
   ```bash
   npx vercel --prod --yes
   ```

### Variables de Entorno
Ninguna credencial se incluye en el repositorio (`.env*` esta listado en `.gitignore`):
* **Vercel:** `BLOB_READ_WRITE_TOKEN`
* **PHP/MySQL local (opcionales):** `DB_HOST`, `DB_NAME`, `DB_USER`, `DB_PASS`

---

## Informacion Academica

* **Institucion:** Tecnologico Nacional de Mexico — Instituto Tecnologico de Ensenada
* **Carrera:** Ingenieria en Sistemas Computacionales
* **Asignatura:** Programacion Web (`AEB-1055`) — Proyecto Final (Unidades 3, 4 y 5)
* **Estudiante:** Carlos Saul Fuentes Alor (No. Control: `24760489`)
* **Grupo:** `5SB`
* **Docente:** Juan Antonio Macklish Galarza
* **Periodo:** Semestre 2026-2
