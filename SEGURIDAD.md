# 🔐 FitPro — Guía de Seguridad y Despliegue

## ¿Qué se protegió y cómo?

### 1. API Key de Anthropic (el cambio más crítico)
**Antes:** el browser hacía `fetch('https://api.anthropic.com/...')` directamente —  
cualquiera con DevTools podía ver las llamadas, fabricar peticiones y gastar tu crédito.

**Ahora:** el browser solo llama a `/api/ai` en *tu propio servidor*. El servidor  
guarda la API key en una variable de entorno y la envía a Anthropic internamente.  
**La key jamás llega al navegador.**

### 2. Datos cifrados en el dispositivo
Los datos del usuario (perfil, plan, progreso) se cifran con **AES-256-GCM**  
(Web Crypto API nativa, sin librerías externas) antes de guardarse en `localStorage`.  
Solo el dispositivo del usuario puede descifrarlos.

### 3. Content Security Policy (CSP)
Bloquea cualquier script, iframe o conexión de red que no venga de tu propio dominio.  
Elimina la superficie de ataque de **XSS** (Cross-Site Scripting).

### 4. Rate Limiting (doble capa)
- **Servidor:** 200 requests / 15 min por IP (global), 20 calls de IA / 10 min por IP
- **Cliente:** máximo 10 llamadas de IA por minuto (fallback si el server falla)

### 5. Tokens de Request Anti-CSRF
Cada página genera un token firmado con HMAC-SHA256 que expira en 2 horas.  
Las llamadas a `/api/ai` sin un token válido son rechazadas con **403**.

### 6. Sanitización de inputs
Todos los datos del usuario pasan por `sanitize()` antes de llegar al LLM.  
Elimina caracteres peligrosos (`<`, `>`, `"`, `'`) y limita la longitud.

### 7. Headers de seguridad HTTP
Añadidos tanto en el servidor Express como en el Service Worker:
- `X-Frame-Options: DENY` → imposible embeber en iframes (clickjacking)
- `X-Content-Type-Options: nosniff` → previene MIME sniffing
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()`
- `HSTS` con preload en producción (obliga HTTPS por 2 años)

### 8. HTTPS obligatorio
- El servidor redirige HTTP → HTTPS en producción
- El Service Worker bloquea requests HTTP
- Compatible con Cloudflare (recomendado), Nginx, o SSL propio

---

## Estructura de archivos

```
fitpro/
├── server.js          ← Proxy seguro (Node.js + Express)
├── package.json       ← Dependencias
├── .env.example       ← Plantilla de variables de entorno
├── .env               ← TU configuración real (NO subir a git!)
├── .gitignore         ← Excluye .env y node_modules
└── public/            ← Archivos estáticos servidos por Express
    ├── index.html     ← App frontend (sin API key)
    ├── sw.js          ← Service Worker endurecido
    └── manifest.json  ← PWA manifest
```

---

## Configuración inicial

### 1. Instalar dependencias
```bash
npm install
```

### 2. Configurar variables de entorno
```bash
cp .env.example .env
```
Edita `.env` y rellena:
- `ANTHROPIC_API_KEY` → tu key de [console.anthropic.com](https://console.anthropic.com)
- `TOKEN_SECRET` → genera con: `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
- `ALLOWED_ORIGIN` → tu dominio en producción (ej: `https://fitpro.midominio.com`)

### 3. Mover el frontend a `/public`
```bash
mkdir public
mv index.html sw.js manifest.json public/
# Copia también la carpeta icons/ si la tienes
```

### 4. Crear `.gitignore`
```
node_modules/
.env
```

---

## Despliegue en producción

### Opción A – Railway / Render / Fly.io (más fácil)
1. Sube el código a GitHub (sin `.env`)
2. Conecta el repo en Railway/Render
3. Añade las variables de entorno en el panel
4. Deploy automático ✅

### Opción B – VPS propio con Nginx + Certbot
```nginx
server {
    listen 443 ssl http2;
    server_name tudominio.com;

    ssl_certificate     /etc/letsencrypt/live/tudominio.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/tudominio.com/privkey.pem;

    # Protección extra de headers
    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;

    location / {
        proxy_pass http://localhost:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Real-IP $remote_addr;
    }
}

server {
    listen 80;
    server_name tudominio.com;
    return 301 https://$host$request_uri;
}
```

### Opción C – Cloudflare + cualquier hosting
- Activa **Cloudflare Proxy** (el ícono naranja) → oculta tu IP real
- Activa **Always Use HTTPS** en Cloudflare
- Activa **Bot Fight Mode** para bloquear scrapers
- Activa **Rate Limiting** de Cloudflare como capa adicional

---

## Lo que NO puede protegerse solo con código

| Amenaza | Solución necesaria |
|---|---|
| Ataques DDoS volumétricos | Cloudflare o similar (WAF) |
| Vulnerabilidades del servidor | Actualizar Node.js y dependencias |
| Fuerza bruta a la IP | Cloudflare o fail2ban en VPS |
| Robo físico del dispositivo | El cifrado AES-GCM lo mitiga |
| Vulnerabilidades de la red WiFi | HTTPS lo resuelve |

---

## Lista de verificación antes de lanzar

- [ ] `ANTHROPIC_API_KEY` configurada en `.env`
- [ ] `TOKEN_SECRET` es un string aleatorio de 64+ caracteres
- [ ] `.env` está en `.gitignore`
- [ ] El dominio usa HTTPS (certificado válido)
- [ ] `NODE_ENV=production` en el servidor
- [ ] `ALLOWED_ORIGIN` apunta a tu dominio exacto
- [ ] `npm audit` sin vulnerabilidades críticas
- [ ] Cloudflare o similar habilitado (opcional pero recomendado)
