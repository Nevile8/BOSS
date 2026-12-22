# BOSS · Bitácora Open Source Software

> Cada vulnerabilidad, una decisión con evidencia.

BOSS cruza las alertas de los escáneres de dependencias (Trivy, Snyk, Dependabot, npm audit, pip-audit) con lo que
realmente se ejecuta en producción (eBPF) y registra cada decisión con quién la tomó, por qué y con qué evidencia, en
una bitácora con cadena de hashes lista para la ANCI y la auditoría (Ley 21.663).

Este repositorio es la versión de software real del prototipo HTML de la Entrega 3. Se construye por pasos:

| Paso | Contenido | Estado |
| --- | --- | --- |
| 1 · Base | Usuarios, login y roles; inventario de apps y servicios con CSV; registro de auditoría; datos de demostración | Listo |
| 2 · Datos | Importar escáneres y logs eBPF (Tetragon), normalizar, agrupar y cruzar con ejecución | Listo |
| 3 · Ciclo | Prioridad SSVC con CISA KEV, EPSS, CVSS y eBPF; plazos editables; ciclo de vida; cierre por re-escaneo | Listo |
| 4 · Evidencia | Decisiones con aprobación y separación de funciones, bitácora con cadena de hashes en el servidor, vencimientos, exportes PDF y JSON, "¿Estuvimos expuestos?" | Listo |
| 5 · Incidentes | Eventos sospechosos de eBPF vinculados al componente vulnerable, incidentes con plazos Ley 21.663, borrador de alerta temprana para ANCI, panel de inicio | Listo |

## Levantar con Docker (recomendado)

```bash
cp .env.example .env      # opcional: cambia contraseñas y clave secreta
docker compose up --build
```

Abre <http://localhost:8080> y entra con el administrador inicial:

- Correo: `admin@boss.local`
- Contraseña: `boss-admin-2026` (cámbiala en **Mi cuenta** o con `BOSS_ADMIN_PASSWORD`)

Luego, en **Datos de demostración**, carga uno de los conjuntos:

- **Banco Austral (simulado)**: el banco ficticio del prototipo, con 4 servicios (2 esenciales), 8 apps y 9 personas.
  Importa exports simulados de Trivy, Snyk y Dependabot (46 alertas, 22 hallazgos) y un día de log eBPF con un ataque
  tipo Log4Shell a `pagos-api`.
- **Laboratorio OWASP (datos reales)**: OWASP Juice Shop y OWASP PyGoat con los exports reales de npm audit y
  pip-audit (240 alertas, 239 hallazgos) y un día de log eBPF con una explotación de deserialización YAML en PyGoat.

Con datos demo cargados, la pantalla de login lista a las personas de demostración (contraseña `boss-demo-2026`) para
entrar con cada rol en un clic.

## Importar datos (paso 2)

En **Importar datos** se sube un archivo y BOSS detecta el formato:

| Formato | Cómo generarlo | Notas |
| --- | --- | --- |
| Trivy | `trivy image -f json -o trivy.json <imagen>` | La imagen identifica la app |
| Snyk | `snyk test --json > snyk.json` | `projectName` identifica la app |
| Dependabot | `gh api repos/<org>/<repo>/dependabot/alerts > dependabot.json` | El repositorio identifica la app |
| npm audit | `npm audit --json > npm-audit.json` | Elegir la app; adjuntar `package-lock.json` para conocer versiones |
| pip-audit | `pip-audit -r requirements.txt -f json > pip-audit.json` | Elegir la app |
| Log eBPF | Tetragon con política de `security_file_open` y `tcp_connect`, salida JSONL | Pods se asocian a apps por etiqueta `app`, workload, imagen o namespace |

Cada alerta se normaliza a CVE (o GHSA) y PURL; la misma vulnerabilidad en el mismo paquete y app es un solo
hallazgo aunque la reporten varios escáneres. La severidad y el CVSS que faltan se completan con OSV.dev (hay una caché
incluida para usar la demo sin internet; `BOSS_ENRICH_ONLINE=false` desactiva la consulta en línea). Cada archivo se
guarda comprimido con su SHA-256 y se puede descargar desde el historial.

Con un log eBPF, cada hallazgo queda **cargado en memoria** (algún proceso abrió el archivo del componente),
**no cargado** o **sin dato** (binario Go estático o app sin log).

### Archivos de demostración

Están en `backend/app/demo/files/` y sirven para mostrar la importación en vivo:

- `banco-austral/`: `export-trivy.json`, `export-snyk.json`, `export-dependabot.json`, `ebpf-tetragon.jsonl`
- `laboratorio-owasp/`: `npm-audit-juiceshop.json` (+ `juiceshop-package-lock.json`), `pip-audit-pygoat.json`,
  `ebpf-tetragon.jsonl`

Los logs eBPF son simulados con el formato real de Tetragon y se regeneran igual con
`cd backend && python -m app.demo.generate_ebpf`.

`banco-austral/export-trivy-reescaneo.json` es el Trivy del día siguiente, para mostrar el re-escaneo en vivo: ya no
trae libssl3 en `pagos-api` ni en `transferencias-worker` (se cierran solos), ya no trae lodash en `portal-clientes`
(sigue abierto porque Snyk y Dependabot aún lo reportan) y aparece Text4Shell (CVE-2022-42889) en `credito-core`.
Si antes marcas Log4Shell de `pagos-api` como parchado, el re-escaneo lo reabre porque sigue ahí.

## Priorización y plazos (paso 3)

BOSS combina métodos conocidos en capas, cada uno para lo que hace bien. Todo se ve en **Priorización** y en el
detalle de cada hallazgo ("Por qué esta prioridad").

1. **Acción con el árbol SSVC de CISA** (Track, Track*, Attend, Act). La tabla es la oficial de CERT/CC y CISA
   (`backend/app/ingest/ssvc_cisa_2_0_3.csv`). Sus entradas:
   - *Explotación*: activa si la CVE está en **CISA KEV**; exploit probable si **EPSS** ≥ umbral (10 % por defecto).
   - *Automatizable*: vector **CVSS** AV:N/AC:L/PR:N/UI:N.
   - *Impacto técnico*: total si CVSS tiene C:H e I:H.
   - *Misión y bienestar*: alto si es servicio esencial (Ley 21.663) en producción; medio si es esencial fuera de
     producción o está expuesta a internet; bajo en el resto.
2. **Ajuste por eBPF** (aporte de BOSS): si el componente nunca se cargó en memoria, la acción baja un nivel. Lo que
   está en KEV no baja de Attend.
3. **Puntaje 0–100** para ordenar dentro de cada acción (Riesgo = probabilidad × impacto, como OWASP Risk Rating y
   NIST SP 800-30): `100 × severidad CVSS × amenaza (KEV/EPSS) × alcanzabilidad (eBPF) × activo`.
4. **Plazo** según la acción (Act 1 día, Attend 7, Track* 30, Track 60, Track nunca cargado 90), contado desde la
   detección real o desde la reapertura. Estados: a tiempo, por vencer, vencido, atendido, cerrado a tiempo o fuera
   de plazo. Administración edita plazos, umbrales y pesos; cada cambio queda en la auditoría.

Fuentes: el catálogo KEV viene incluido (CISA, versión 2026.12.18) y se actualiza desde el espejo oficial de CISA en
GitHub; EPSS viene en caché para las CVE de la demo (FIRST, 21-12-2026) y se consulta en `api.first.org`. El botón
**Actualizar KEV y EPSS** y cada importación las refrescan si `BOSS_ENRICH_ONLINE=true`.

**Ciclo de vida**: nuevo, en investigación, mitigado, riesgo aceptado, parchado, cerrado, reabierto. Analistas y
administración pueden mover cualquier hallazgo; el dueño de una app puede marcar los suyos en investigación, mitigado
o parchado. Aceptar riesgo, cerrar y reabrir piden motivo. Cada cambio queda en la historia del hallazgo.

**Re-escaneo**: al importar un export, lo que ese escáner reportaba antes en esas apps y ya no aparece deja de estar
activo; si ningún escáner lo sigue reportando, se cierra con el motivo. Lo cerrado que vuelve a aparecer se reabre y
su plazo vuelve a correr.

## Decisiones y evidencia (paso 4)

- **Decisiones** desde el detalle de un hallazgo: investigar, parchar, mitigar o aceptar el riesgo, con motivo (mínimo
  15 caracteres), apps cubiertas, responsable y aprobador elegidos entre usuarios reales, y fecha de revisión. Se guarda
  una copia de la evidencia del momento: estado eBPF con el SHA-256 del evento y del log, prioridad y escáneres.
- **Aprobación**: mitigar y aceptar el riesgo quedan pendientes hasta que el aprobador elegido (rol aprobador) las
  apruebe o rechace. Quien propone no puede aprobar. Investigar y parchar se aplican al tiro.
- **Vencimientos**: en la fecha de revisión, el hallazgo se reabre, su plazo vuelve a correr y se avisa al dueño, al
  responsable y al aprobador (revisión al iniciar y cada 10 minutos).
- **Bitácora de solo agregar**: cada propuesta, aprobación, rechazo, vencimiento y cambio de estado entra a
  `ledger_entries` con hora del servidor y hash SHA-256 encadenado al anterior. Un trigger en PostgreSQL (y en SQLite)
  rechaza cualquier `UPDATE` o `DELETE`. **Verificar integridad** recalcula la cadena y marca la primera entrada rota.
  En modo demo, **Simular alteración** cambia una entrada saltándose el trigger (como alguien con acceso a la base) para
  mostrar la detección, y **Restaurar** la deja como estaba.
- **Paquete de evidencia** en PDF o JSON, filtrado por CVE, app o periodo: decisiones con su evidencia, entradas con sus
  hashes, cabeza de la cadena y cómo verificarla (incluye un script en Python).
- **¿Estuvimos expuestos?**: por CVE, GHSA o paquete, responde por servicio con las apps afectadas, si eBPF vio el
  componente cargado, la ventana de exposición y la última decisión. Cada consulta queda en la auditoría.
- **Avisos** dentro de la app: pedidos de aprobación, decisiones resueltas y vencimientos.

La demo Banco Austral trae una aceptación de riesgo aprobada (minimist), una mitigación pendiente de Daniela Vera
(HTTP/2 rapid reset), una aceptación ya vencida que reabrió liblzma5 y un parche de axios que el re-escaneo reabre.
Entra como `daniela.vera@bancoaustral.example` para aprobar.

## Incidentes y panel (paso 5)

- **Eventos sospechosos en el log eBPF**: al importar un log de Tetragon, BOSS sigue la ascendencia de cada proceso y
  marca una app que lanza una shell, herramientas de red (`nc`, `socat`), descargas desde una shell, conexiones LDAP o
  RMI hacia Internet (inyección JNDI), puertos típicos de shell inversa y lecturas de archivos sensibles (`/etc/shadow`,
  el token de la cuenta de servicio). Los pasos de una misma cadena se agrupan en una alerta con el SHA-256 de cada línea.
- **Vínculo con el componente vulnerable**: firmas conocidas (la JVM abre LDAP → `log4j-core`), archivos que el mismo
  proceso abrió justo antes (PyGoat abre `yaml/constructor.py` → `pyyaml`) y, si no hay nada de eso, los hallazgos
  cargados de mayor prioridad de la app. Cada candidato trae su motivo y su nivel de confianza.
- **Incidentes con plazos de la Ley 21.663** calculados en el servidor desde la toma de conocimiento: alerta temprana en
  3 horas, segundo reporte en 72 horas (24 si es OIV y afecta un servicio esencial), plan de acción en 7 días (OIV) e
  informe final 15 días después de la alerta temprana. Para bancos, aviso a la CMF en 30 minutos. Cada envío se
  registra con hora y folio, entra a la bitácora y no se puede cerrar el incidente sin la alerta temprana y el segundo
  reporte. Hay avisos cuando un plazo está por vencer y cuando vence (revisión cada minuto).
- **Borrador de alerta temprana para ANCI** en Markdown, TXT o PDF: entidad y contacto, activos afectados, indicadores
  de compromiso, línea de tiempo eBPF con hashes, CVE vinculadas, decisiones previas, plazos y cabeza de la bitácora.
- **Perfil de la organización** (administración): sector, si es OIV y contacto para los reportes.
- **Panel de inicio**: abiertos, plazo vencido, sin decisión, cargados en servicio esencial, KEV, MTTR, eventos eBPF sin
  revisar, incidentes con cuenta regresiva y un bloque «Para ti» con lo asignado, lo por vencer y las aprobaciones.

La demo Banco Austral trae el incidente INC-2026-001 (Log4Shell en pagos-api) declarado hace 80 minutos, con el aviso a
la CMF ya enviado y la alerta temprana corriendo. En el Laboratorio OWASP la alerta de PyGoat (shell inversa con `nc`)
queda sin revisar para declararla en vivo.

Guía de uso completa: [docs/guia-de-uso.md](docs/guia-de-uso.md).

## Versión de escritorio (BOSS.exe)

Para demos y uso individual en Windows hay un ejecutable que no necesita Docker, PostgreSQL ni Python: trae la API, las
pantallas y una base SQLite local.

1. Descarga `BOSS.exe` desde los releases de GitHub, o desde el artefacto **BOSS-windows** de la última ejecución de
   **Ejecutable de escritorio** en la pestaña Actions.
2. Ábrelo con doble clic. La primera vez Windows SmartScreen avisa que el programa no está firmado: elige
   **Más información** y luego **Ejecutar de todas formas**.
3. Se abre una ventana con la dirección (por defecto <http://127.0.0.1:8765>) y BOSS se abre en el navegador. Entra con
   `admin@boss.local` / `boss-admin-2026` y carga un conjunto en **Datos de demostración**.
4. Para cerrar BOSS, cierra esa ventana.

Los datos quedan en `%LOCALAPPDATA%\BOSS` (`boss.db` y la clave de sesión); borrar esa carpeta deja BOSS como nuevo.
Opciones: `BOSS.exe --port 9000`, `--data <carpeta>`, `--no-browser`.

Para armarlo a mano en Windows (también funciona en Linux y macOS para ese sistema):

```bash
cd frontend && npm ci && npm run build
cd ../backend && pip install -r requirements.txt -r requirements-desktop.txt
pyinstaller desktop/boss.spec --noconfirm        # queda en backend/dist/
```

Una etiqueta `v*` (por ejemplo `git tag v1.0.0 && git push origin v1.0.0`) publica un release con `BOSS.exe` adjunto.

## Roles

| Rol | Puede |
| --- | --- |
| Administración | Todo, incluidos usuarios, datos demo y registro de auditoría |
| Analista de seguridad | Editar el inventario, importar datos, cambiar estados, proponer decisiones, declarar y llevar incidentes |
| Dueño de aplicación | Proponer decisiones y marcar investigando o parchado, solo en sus apps |
| Aprobador | Aprobar o rechazar mitigaciones y aceptaciones de riesgo donde fue elegido |
| Auditor | Solo lectura, incluido el registro de auditoría |

## Arquitectura

```mermaid
flowchart LR
  B[Navegador] -->|HTTP :8080| W[web: nginx + React]
  W -->|/api| A[api: FastAPI]
  A --> D[(db: PostgreSQL 16)]
```

| Carpeta | Qué es |
| --- | --- |
| `backend/` | API en Python 3.13 con FastAPI, SQLAlchemy 2 y Alembic. Documentación interactiva en `/docs` (OpenAPI). |
| `backend/app/demo/` | Conjuntos de datos de demostración en JSON y su cargador |
| `frontend/` | React 19 + TypeScript (Vite), servido por nginx en producción |
| `docs/ejemplo-apps.csv` | Ejemplo para importar apps |

### Seguridad de la base

- Contraseñas con Argon2; mínimo 10 caracteres.
- Sesión en cookie `httponly` y `SameSite=Strict`; protección CSRF de doble envío en toda escritura.
- Límite de 5 intentos de login fallidos por IP y correo cada 5 minutos; mismo mensaje si el correo no existe.
- Registro de auditoría de logins, cambios de inventario, usuarios y cargas de datos.
- Encabezados de seguridad y Content-Security-Policy en nginx; contenedores sin usuario root.

## Desarrollo local sin Docker

Requiere Python 3.13, Node 22 y PostgreSQL 16 con una base `boss` (usuario y clave `boss`).

```bash
# API
cd backend
pip install -r requirements-dev.txt
alembic upgrade head
uvicorn app.main:app --reload          # http://localhost:8000/docs

# Frontend (otra terminal)
cd frontend
npm install
npm run dev                            # http://localhost:5173 (envía /api al puerto 8000)
```

Pruebas y lint:

```bash
cd backend && ruff check . && pytest -q          # SQLite por defecto; BOSS_TEST_DATABASE_URL para PostgreSQL
cd frontend && npx oxlint src && npm run build
```

La CI de GitHub Actions corre lo mismo contra PostgreSQL y verifica que las migraciones estén al día con los modelos.

## Variables de entorno

| Variable | Por defecto | Uso |
| --- | --- | --- |
| `BOSS_DATABASE_URL` | `postgresql+psycopg://boss:boss@localhost:5432/boss` | Conexión a la base |
| `BOSS_SECRET_KEY` | clave de ejemplo | Firma de sesiones. **Cámbiala** fuera de tu computador |
| `BOSS_ADMIN_EMAIL` / `BOSS_ADMIN_PASSWORD` | `admin@boss.local` / `boss-admin-2026` | Administrador que se crea si no hay usuarios |
| `BOSS_DEMO_MODE` | `true` | Habilita la carga de datos demo y muestra los usuarios demo en el login |
| `BOSS_COOKIE_SECURE` | `false` | `true` cuando BOSS se sirve por HTTPS |
| `BOSS_TOKEN_MINUTES` | `480` | Duración de la sesión |
| `BOSS_ENRICH_ONLINE` | `true` | Consultar OSV.dev (severidad y CVSS), CISA KEV y FIRST EPSS en internet |
| `BOSS_TIMEZONE` | `America/Santiago` | Zona horaria de las horas en los borradores para ANCI y la CMF |

Todos los datos de demostración son ficticios (personas, banco y apps). Los dominios `.example` están reservados y no
envían correo.
