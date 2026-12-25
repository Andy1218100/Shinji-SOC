# Referencia técnica de Shinji SOC

Cómo funciona cada parte, qué límites tiene y cómo usar la API. Para instalar, ver el [manual de instalación](INSTALACION.md); para el inicio de sesión, el [manual de MFA](MFA.md).

- [Componentes](#componentes)
- [Detección de intrusos](#detección-de-intrusos)
- [Eventos del sistema y correlación (SIEM)](#eventos-del-sistema-y-correlación-siem)
- [Conexiones del host](#conexiones-del-host)
- [Proxies, Cloudflare y la IP real](#proxies-cloudflare-y-la-ip-real)
- [Eventos de seguridad y bloqueos](#eventos-de-seguridad-y-bloqueos)
- [Descubrimiento automático del agente](#descubrimiento-automático-del-agente)
- [Vulnerabilidades de software](#vulnerabilidades-de-software)
- [Reglas de alerta](#reglas-de-alerta)
- [Disponibilidad: host sin reportar](#disponibilidad-host-sin-reportar)
- [Reportes](#reportes)
- [Mapa de ataques](#mapa-de-ataques)
- [IA: Ollama local o Claude](#ia-ollama-local-o-claude)
- [Auditoría de la IA local con Claude Code (MCP)](#auditoría-de-la-ia-local-con-claude-code-mcp)
- [Configuración desde el panel](#configuración-desde-el-panel)
- [Notificaciones](#notificaciones)
- [Retención de datos](#retención-de-datos)
- [Respaldos](#respaldos)
- [Cuentas, sesiones y MFA](#cuentas-sesiones-y-mfa)
- [Usar la API desde scripts](#usar-la-api-desde-scripts)
- [Actualizar versiones](#actualizar-versiones)
- [Desarrollo](#desarrollo)
- [Tests](#tests)
- [Simulación de ataques](#simulación-de-ataques)
- [Limitaciones conocidas](#limitaciones-conocidas)

## Componentes

| Carpeta | Qué es |
|---|---|
| `server/` | Panel y API (FastAPI, Python 3.12). Recibe métricas, logs, inventario e informes; evalúa reglas de alerta y el motor de detección; cruza el inventario contra OSV.dev; guarda todo en PostgreSQL/TimescaleDB. |
| `agent/` | Agente Python para cada servidor vigilado: un proceso con varias tareas (métricas, logs, inicios de sesión, procesos, inventario, comandos). `install.sh` lo trae embebido. |
| `scripts/` | Instalador del panel (`install.sh`), comprobación de requisitos (`check_requirements.sh`), certificado HTTPS (`tls_cert.sh`), respaldos, restauración, descarga de GeoIP, actualización (`update.sh`, `install_auto_update.sh`), traslado a `/opt` (`move_to_opt.sh`) y tests. |
| `tools/mcp_audit/` | Servidor MCP para auditar la IA local con Claude Code. |

Servicios de `docker-compose.yml`: `db` (TimescaleDB), `ollama` (IA local), `server`, `backup` y, opcional, `cloudflared` (Cloudflare Tunnel, se activa con `COMPOSE_PROFILES=cloudflare`). Postgres (5432) y Ollama (11434) solo escuchan en `127.0.0.1`.

## Detección de intrusos

El motor es **heurístico**: reglas y conteos en ventanas de tiempo, no un modelo de aprendizaje automático. Marca:

| Evento | Criterio (valor por defecto) | Severidad |
|---|---|---|
| Escaneo de rutas | Pedido a una ruta sensible (`/.env`, `/.git`, `/wp-admin`…) o 15 respuestas 404 de una IP en 60 s | advertencia |
| Flood / fuerza bruta HTTP | 50 peticiones de una IP en 60 s | crítica |
| Acceso a una ruta protegida | Cualquier petición a una ruta de **Rutas protegidas** (`PROTECTED_PATHS`, vacía por defecto; para iTop, `/setup`). Coincide por segmento en cualquier nivel: `/setup` cubre `/setup/wizard.php` y `/itop/setup/`, no `/setupfoo`. El evento dice si el servidor sirvió la página (2xx/3xx) o la rechazó | crítica |
| Fuerza bruta SSH | 5 inicios de sesión fallidos de una IP en 10 minutos | crítica si prueba `root` o triplica el umbral |
| Fuerza bruta en la web de Proxmox | El mismo criterio que SSH | igual que SSH |
| Inicio de sesión después de fallos | Un ingreso exitoso desde una IP que venía fallando (posible contraseña adivinada) | crítica |
| Proceso sospechoso | Una cuenta de servicio (`www-data`, `nginx`…) lanza `bash`, `wget`, `python`… (posible webshell) | según las señales |
| Puerto nuevo en escucha | Un puerto que no estaba abierto empieza a escuchar (posible puerta trasera) | crítica si es un shell o intérprete |
| Salida de una cuenta de servicio | Una cuenta de servicio abre una conexión a una IP pública en un puerto poco común (posible *reverse shell*) | crítica si es un shell o intérprete |
| Conexión a red maliciosa | Una conexión saliente a una red de Spamhaus DROP | crítica |
| Ataque web (WAF) | El WAF opcional ([WAF.md](WAF.md)) detecta peticiones que superan el umbral de OWASP CRS; un evento por IP mientras siga abierto | crítica si hay inyección SQL, comandos, inclusión de archivos o XSS |

Los umbrales se ajustan en **Configuración > Detección de intrusos**.

- **Logs web:** el agente lee los logs de acceso en formato *combined* de nginx/apache, con la hora y su zona horaria. Solo vigila los archivos que tienen ese formato; el resto de los logs encontrados se listan en la página del servidor pero no se leen (ver [AGENTE.md](AGENTE.md#qué-logs-lee)). Las líneas con otro formato se ignoran sin error.
- **Inicios de sesión:** salen del journal de systemd (`journalctl`), o de `/var/log/auth.log` si existe. Proxmox VE 8 en adelante no trae rsyslog ni `auth.log`. El agente manda solo los datos ya extraídos (cuándo, servicio, resultado, usuario, IP), nunca las líneas del log.

## Eventos del sistema y correlación (SIEM)

Shinji SOC funciona como un SIEM pequeño: **recolecta** eventos de varias fuentes de cada host, los **normaliza** a un mismo formato (evento con tipo, severidad, host, origen y evidencia), los **correlaciona** entre fuentes y **alerta** con una acción sugerida.

| Fuente | Qué se recolecta |
|---|---|
| Logs de acceso web (nginx/apache, *combined*) | peticiones: escaneos, rutas protegidas, flood |
| WAF (ModSecurity + OWASP CRS) | peticiones que superan el umbral de ataque |
| journal de systemd o `/var/log/auth.log` | logins SSH y Proxmox; fallos de `sudo` y `su`; cuentas nuevas; usuarios agregados a grupos; servicios de systemd que fallan (solo journal) |
| `/proc` del host | puertos en escucha, conexiones salientes, procesos de cuentas de servicio, y quién los lanzó |
| Métricas del agente | CPU, memoria, disco, red; y si el host dejó de reportar |

**Eventos del sistema** (`agent/auth_watch.py`, formatos tomados de Debian 13 y Ubuntu 24.04):

| Evento | Línea de origen | Severidad |
|---|---|---|
| sudo fallido | `alumno : 3 incorrect password attempts ; ... USER=root ; COMMAND=...` | advertencia; crítica con `user NOT in sudoers` (alguien sin permiso intentó ser root) |
| su fallido | `FAILED SU (to root) alumno on pts/0` | advertencia |
| Cuenta de usuario nueva | `new user: name=alumno, UID=1000, ...` | advertencia; crítica con UID 0 (otra cuenta root) |
| Usuario agregado a un grupo con privilegios | `add 'alumno' to group 'sudo'` o `user alumno added by root to group sudo` | crítica. Solo cuentan `sudo`, `wheel`, `admin`, `root`, `adm`, `shadow`, `disk`, `docker`, `lxd` y `libvirt` |
| Servicio de systemd caído | `nginx.service: Failed with result 'exit-code'.` (de PID 1) | advertencia |

sudo, su y los servicios caídos repiten: mientras el evento está abierto, los nuevos suman "veces" en el mismo evento sin volver a avisar. Ninguno tiene acción automática (no hay IP que bloquear ni proceso que terminar).

**Correlación entre fuentes** (`server/app/services/siem.py`):

| Regla | Cuándo | Severidad |
|---|---|---|
| Login exitoso desde una IP que antes atacó la web | Un login SSH o Proxmox correcto desde una IP que en las 24 horas anteriores tuvo peticiones detectadas por el WAF, rutas de escáner o protegidas, o eventos web, en cualquier host | crítica; sugiere bloquear la IP |
| Escalada después de un login sospechoso | Una cuenta nueva o un usuario agregado a un grupo con privilegios en la hora siguiente a un "login después de fallos" o a un login correlacionado en el mismo host | sube a crítica y anota "N min después de ... desde IP" |

A esto se suman las reglas que ya cruzan datos: login después de fallos (fallos y éxito de la misma IP), y puertos o conexiones con quién los lanzó (`/proc` y el paquete Debian).

## Conexiones del host

El agente lee cada minuto las conexiones activas del sistema (`/proc/net/tcp`, `tcp6`, `udp`, `udp6`), sin capturar paquetes. Con `ss -tunapH` (por `sudo`, limitado a ese comando exacto, que solo lee) sabe además qué proceso y qué PID abrió cada una. Manda al panel:

- **los puertos en escucha**, completos cuando cambian o cada 6 horas. El primer envío de cada servidor es la línea base y no genera eventos; después, un puerto nuevo abre un evento una sola vez;
- **las conexiones TCP salientes nuevas a IPs públicas**, con la cuenta, el proceso y si es una cuenta de servicio (la misma regla del descubrimiento: UID menor a 1000 o shell `nologin`, sin contar `root` ni el agente).

El panel marca como sospechosa la salida de una cuenta de servicio a puertos que no sean DNS (53), HTTP/HTTPS (80, 443), NTP (123) o DNS sobre TLS (853), y cualquier salida a una red de Spamhaus DROP. La acción sugerida es terminar el proceso: bloquear la IP con fail2ban corta lo que entra, no lo que sale.

**Quién lo hizo.** Con cada puerto y cada conexión, el agente manda el contexto del proceso, leído de `/proc/<pid>/` sin `sudo` (`agent/proc_context.py`):

| Dato | De dónde sale |
|---|---|
| Servicio de systemd que lo lanzó (`nginx.service`), o la sesión SSH/consola de un usuario | `/proc/<pid>/cgroup` |
| Usuario que había iniciado sesión, aunque después usara `sudo` | `/proc/<pid>/loginuid` |
| Contenedor (podman, docker, LXC) | `/proc/<pid>/cgroup` |
| Cadena de procesos padre (hasta 4) | `/proc/<pid>/status` |
| Paquete Debian del programa | `dpkg-query -S` |

Con eso el panel calcula señales (`server/app/services/known_processes.py`) y se las da a la IA como hechos:

- **de intrusión:** un shell o una herramienta de red (`bash`, `nc`, `socat`...) con el puerto o la conexión; un comando de *reverse shell* o de descargar y ejecutar; un programa que corre desde `/tmp`, `/var/tmp` o `/dev/shm`; un shell o intérprete lanzado por el servidor web (webshell). Con alguna, el evento es crítico;
- **de proceso legítimo:** lo lanzó un servicio de systemd, el programa es de un paquete Debian, corre en un contenedor, escucha solo en `127.0.0.1`.

La notificación de estos eventos (puerto nuevo, salida de cuenta de servicio, conexión maliciosa, proceso sospechoso) sale **después** del análisis de la IA, con quién lo hizo y la recomendación. Si la IA tarda más de 4 minutos o falla, sale igual sin ella.

**Procesos conocidos.** En un evento de puerto nuevo o de salida de una cuenta de servicio, **Es normal** marca el programa como conocido (pide MFA, porque silencia alertas). La regla puede fijar también la cuenta y el servicio de systemd, y valer para ese host o para todos. Los eventos siguientes que coinciden quedan como **info** en "Solo historial": sin notificación ni análisis de IA. Límites a propósito:

- nunca para un shell o una herramienta de red;
- para un intérprete (`python`, `node`, `php`, `perl`, `ruby`) hay que fijar la cuenta;
- si el evento tiene una señal de intrusión, la regla no aplica y se alerta igual.

Las reglas se ven y se quitan en **Seguridad > Procesos conocidos**.

Frente a una captura con `tcpdump`, esto dice qué proceso y qué cuenta hizo cada conexión. Con HTTPS, una captura tampoco vería el contenido: TLS está diseñado para impedirlo ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)).

Para desactivarlo en un servidor, pon `connections: enabled: false` en `/opt/shinji-soc-agent/config.yaml` y reinicia el agente.

**Listas de redes maliciosas.** El panel descarga una vez al día la lista DROP de [The Spamhaus Project](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) (redes usadas por operaciones de spam y cibercrimen; gratuita, con [condiciones de uso](https://www.spamhaus.org/drop/terms/) que piden no descargarla más de una vez por hora y dar crédito). Además de las conexiones salientes, los eventos de cualquier tipo cuya IP esté en esa lista quedan marcados. Se desactiva en **Configuración > Detección de intrusos > Listas de redes maliciosas**.

## Proxies, Cloudflare y la IP real

Detrás de Cloudflare o de un túnel, el servidor web recibe la conexión del proxy: Cloudflare indica que "a Cloudflare IP address is logged by default", y la IP del visitante viaja en la cabecera `CF-Connecting-IP` ([Cloudflare](https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/)). Por eso:

- **Nunca se propone bloquear una IP de Cloudflare ni de un proxy de confianza.** Bloquearla no frena al atacante y corta tráfico legítimo. El evento queda, sin la acción.
- **Si el log trae la IP real, se usa esa.** El agente toma el último campo entre comillas después del user-agent. El panel solo le cree cuando la conexión viene de un proxy, porque cualquiera puede escribir esa cabecera.
- **Si el log no la trae**, los pedidos del proxy no cuentan para "fuerza bruta" (serían todos los visitantes juntos) y los escaneos se marcan "detrás de proxy".

Proxies de confianza: los rangos de Cloudflare se reconocen solos (se actualizan a diario desde [cloudflare.com/ips](https://www.cloudflare.com/ips/)); los demás se configuran en **Configuración > Detección de intrusos > Proxies y túneles de confianza** (por defecto, solo la propia máquina: `127.0.0.0/8, ::1`). Un `cloudflared` en un contenedor de Docker llega desde la red de Docker (por ejemplo `172.18.0.0/16`).

Para que el log traiga la IP real:

- **nginx detrás de Cloudflare:** el módulo `ngx_http_realip_module` con `set_real_ip_from` (los rangos de Cloudflare) y `real_ip_header CF-Connecting-IP;` hace que la IP real sea la primera del log ([Cloudflare](https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/)). Otra opción es agregarla al final del formato del log:

  ```nginx
  log_format shinji '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_cf_connecting_ip"';
  ```

- **Apache:** `mod_remoteip` con `RemoteIPHeader CF-Connecting-IP` y `%a` en el `LogFormat` (misma fuente).
- **Aplicaciones con su propio servidor web** (por ejemplo, el panel de AMP): el agente solo entiende logs en formato *combined*; si la aplicación no los escribe, sus pedidos no llegan al detector web. El WAF opcional ([WAF.md](WAF.md)) lo resuelve: escribe ese log con la IP real. Las conexiones (sección anterior) sí se vigilan igual.

## Eventos de seguridad y bloqueos

Cada detección genera un evento con una explicación de la IA y una acción sugerida: bloquear la IP o terminar el proceso. Un admin aprueba la acción en **Seguridad**; la única excepción es el [bloqueo automático](#bloqueo-automático), corto y solo para ataques claros. Al aprobar, el servidor deja un comando en cola; el agente lo recoge en su siguiente consulta (cada 10 s) y lo ejecuta. Terminar un proceso siempre requiere aprobación.

En **Seguridad > Alertas**, las pestañas separan lo que espera una decisión (tiene acción y nadie la aprobó ni descartó), lo abierto, lo que es solo historial (procesos conocidos) y lo resuelto. El estado dice qué pasó de verdad: "IP bloqueada 6 horas en AMP" cuando el agente confirmó, "Bloqueada sola 5 min en AMP" si fue automático, "El agente no pudo: ..." con su error, o "Aprobada: esperando al agente". El WAF en modo bloqueo corta peticiones una por una con un 403 y no figura como IP bloqueada.

### Duración y escalado

Cada bloqueo de IP tiene una duración: 5 min, 30 min, 1 hora, 6 horas, 24 horas, 3 días o 1 semana. Al aprobar, eliges la duración junto al botón **Bloquear**; el panel propone la que sigue en la escalera según los bloqueos que tuvo esa IP en los últimos 30 días, en cualquier host: el primero, 5 min; el segundo, 30 min; el tercero, 1 hora, y así hasta 1 semana.

En **Seguridad > IPs bloqueadas** se ve cuándo vence cada bloqueo y cuántos lleva la IP. **Alargar** cambia el vencimiento: el plazo nuevo corre desde ese momento, con tope de 1 semana desde que empezó el bloqueo, y no hace falta que el agente haga nada. **Desbloquear** lo termina antes. Al vencer, el panel manda el desbloqueo al agente en el siguiente ciclo de alertas (cada 30 s por defecto, `ALERT_EVAL_INTERVAL_SECONDS`), y el agente lo aplica en su siguiente consulta.

El tope de 1 semana es el `bantime` del jail: si el panel está caído cuando vence un bloqueo, fail2ban suelta la IP igual a la semana. Según el código de fail2ban (rama `master`, `restoreCurrentBans` en `fail2ban/server/jail.py` y `_getCurrentBans` en `fail2ban/server/database.py`), al reiniciarse restaura los bloqueos que no vencieron. No verifiqué que la versión empaquetada de cada distribución haga lo mismo.

### Bloqueo automático

Con **Configuración > Bloqueo de IPs > Bloquear solo los ataques claros** (`AUTO_BLOCK_ENABLED`, activado por defecto), el panel bloquea la IP sin esperar aprobación, y solo por poco tiempo: hasta **Duración máxima automática** (`AUTO_BLOCK_MAX`, 5 min por defecto). Si la IP vuelve a atacar después de que vence, es un evento nuevo y un bloqueo nuevo: el automático se queda en 5 min y el evento dice qué duración sugiere la escalera, para que la alargues tú. Con `AUTO_BLOCK_MAX` más alto, el panel también escala solo hasta ese límite.

Se bloquean solos:

| Evento | Condición |
|---|---|
| Fuerza bruta por SSH o la web de Proxmox | al pasar el umbral de logins fallidos |
| Fuerza bruta HTTP | al pasar el umbral de peticiones |
| Escaneo de rutas web | 3 rutas de escáner distintas (`/.env`, `/.git`, `/wp-login.php`...) dentro de la ventana del IDS. Una sola ruta, o muchos 404, lo decides tú |
| Acceso a una ruta protegida | siempre |
| Ataque web (WAF) | crítico, con 3 peticiones o más y más de una ruta o tipo de ataque. Una regla repetida en una sola ruta puede ser un falso positivo |
| Cualquier evento que sugiere bloquear | si la IP está en Spamhaus DROP |

Nunca se bloquean solos: los logins exitosos (login después de fallos, login desde una IP que atacó la web), las IPs de Cloudflare o de un proxy de confianza, las IPs privadas (salvo **También IPs privadas**, `AUTO_BLOCK_PRIVATE`) y las de la [lista blanca](#lista-blanca). El bloqueo es en el firewall del host y corta todo, también SSH: pon en la lista blanca las IPs desde las que entras.

El evento queda resuelto con "Bloqueo automatico: 5 min (1er bloqueo de esta IP en 30 dias): fuerza bruta: 6 logins fallidos en 600 s", el aviso de Telegram, ntfy o correo lo dice, y el reporte del incidente lo registra como "Automático".

### Lista blanca

En **Seguridad > Lista blanca** van las IPs o rangos que nunca se bloquean solos: tu casa, la oficina, un monitor externo. Tampoco se pueden bloquear a mano desde una alerta: el panel pide quitarlas antes de la lista, y la alerta muestra "En lista blanca" en vez del botón **Bloquear**. Los eventos de esas IPs se siguen registrando y avisando.

- **Agregar** pide el código MFA, porque una IP de la lista no se bloquea nunca sola. Acepta una IP o un rango (`203.0.113.10`, `198.51.100.0/24`), como mucho `/8` en IPv4 y `/32` en IPv6. Si la IP estaba bloqueada (por ejemplo, te bloqueaste a ti mismo y entras desde el teléfono), se desbloquea en todos los hosts.
- **IP pública del panel:** con **Configuración > Bloqueo de IPs > Agregar sola la IP pública de este panel** (`ALLOWLIST_PUBLIC_IP`, activado por defecto), el panel le pregunta su IP pública a `api.ipify.org` (si no responde, a `ipv4.icanhazip.com` y luego a `ifconfig.me`) al arrancar y cada 6 horas (**Revisar la IP pública cada**, `PUBLIC_IP_REFRESH_HOURS`), y la mantiene en la lista. Si cambia, la anterior sale. Si ningún servicio responde, se queda la última conocida y se reintenta en 10 minutos. **Revisar ahora** la consulta en el momento. Esto protege tu IP solo si te conectas desde la misma red que el panel; desde otra red (la universidad, el teléfono), agrégala a mano.

El bloqueo usa fail2ban con un jail propio (`shinjisoc`) que no detecta nada por su cuenta: solo recibe los bloqueos del panel. El agente corre como un usuario sin privilegios; su `sudoers` solo le permite `fail2ban-client set * banip/unbanip *`, terminar procesos con `kill_process.sh`, dar lectura a logs con `grant_log_access.sh`, leer las conexiones con `ss -tunapH` y cambiar el modo del WAF (`shinji-soc-waf modo deteccion|bloqueo`, desde la página del host con MFA).

## Descubrimiento automático del agente

Al arrancar (y una vez al día), el agente describe el sistema: SO, hardware, servicios, puertos en escucha. A partir de eso decide qué vigilar en ese servidor, sin editar su configuración a mano. Con esos datos, la IA local escribe un informe que se ve en la página del servidor.

- **Logs:** además de las rutas conocidas de nginx/apache, busca archivos `.log` o dentro de carpetas `log`/`logs` en `/var/log`, `/opt`, `/srv`, `/home` y `/root`. Ignora árboles que solo traen ruido y pueden ser enormes (almacenamiento de imágenes de Docker/Podman, `.cache`, `node_modules`, `.git`). Cada carpeta raíz tiene su propio presupuesto de búsqueda, para que una carpeta enorme no deje sin revisar a las demás.
- **Logs sin permiso:** el informe separa "logs encontrados pero sin permiso" y "carpetas que no se pudieron abrir". El botón **Dar acceso** (admin, pide MFA) da al usuario del agente permiso de **solo lectura** (ACL) sobre esa ruta, sin tocar dueños ni permisos. El servidor solo acepta rutas que el último informe de ese servidor reportó como bloqueadas, y el agente solo bajo `/var/log`, `/opt`, `/srv` o `/home` (nunca `/root`).
- **Cuentas de servicio:** cualquier cuenta de sistema (UID menor a 1000, o shell `nologin`/`false`) con un proceso corriendo, salvo `root` y el propio agente.

Para fijar rutas o cuentas a mano, edita `/opt/shinji-soc-agent/config.yaml` (ver `agent/config.example.yaml`) y reinicia el servicio: lo que se fija ahí gana sobre lo detectado.

## Vulnerabilidades de software

El agente manda una vez al día el inventario de paquetes (`dpkg`), con el paquete fuente de Debian de cada binario. El servidor lo cruza contra [OSV.dev](https://osv.dev) (base de datos de vulnerabilidades, gratuita y sin cuenta) con el ecosistema de la versión de Debian del servidor. Después pide a la IA una recomendación de 2 o 3 frases por paquete, **a partir de los datos de OSV**: la IA nunca decide por su cuenta si algo es vulnerable.

- **Por paquete, no por CVE:** en un servidor real había 716 CVEs en 97 paquetes; con un modelo chico en CPU, una respuesta por CVE eran horas.
- **Por fuente, no por binario:** OSV indexa por paquete fuente. Consultando por binario, `libssl3t64` devolvía 0 avisos y `openssl` 294.
- **Dos fases:** primero los datos (consultas en paralelo; en un Proxmox con ~1500 paquetes, de más de 25 minutos a 6 segundos), después la IA, sin demorar los datos.

En **Vulnerabilidades**, una pestaña por servidor:

- **Escanear ahora** pide al agente el inventario actual y escanea apenas llega. Sirve después de un `apt upgrade`.
- **Con solución disponible:** paquetes con versión corregida. Son los únicos que suman en el aviso del menú lateral.
- **Sin solución todavía:** Debian no publicó parche; es solo un aviso.
- **Sin importancia o no aplican:** los que Debian marca `unimportant` y las cabeceras del kernel de Debian (`linux-libc-dev`) en Proxmox, que usa otro kernel.
- **Resueltas:** lo que dejó de aplicar, con el motivo ("actualizado a X" o "paquete desinstalado").

Muchos hallazgos no son explotables en la práctica: Debian deja como vulnerables, sin versión corregida, los CVEs que clasifica `unimportant` (por ejemplo, todos los de `binutils`, que [no tiene soporte de seguridad](https://security-tracker.debian.org/tracker/CVE-2017-13716)). Los paquetes compilados por Proxmox (versión con `pve`) se marcan aparte, porque OSV los compara contra el paquete de Debian. Los paquetes de repositorios de terceros no están en OSV y no se revisan.

## Reglas de alerta

Umbrales sobre las métricas (CPU, memoria, disco, red). Una regla sin servidor aplica a todos. El servidor las evalúa cada 30 s y, al dispararse una alerta, pide a la IA la causa probable y qué hacer.

```bash
curl -b cookies.txt -X POST https://panel.tudominio.com/api/v1/alert-rules \
  -H "Content-Type: application/json" \
  -d '{"name": "CPU alta", "metric_field": "cpu_percent", "operator": ">", "threshold": 90, "severity": "critical"}'
```

## Disponibilidad: host sin reportar

El agente manda métricas cada 15 s. Si un host pasa **Host sin reportar tras** (`HOST_OFFLINE_SECONDS`, 180 s por defecto, en **Configuración > Escaneos y alertas**) sin mandar, el panel abre una caída y avisa como crítico: "no manda datos al panel hace N min: puede estar apagado, sin red o con el agente detenido". No distingue la causa. Cuando vuelve a reportar, cierra la caída y avisa cuánto estuvo sin reportar. Un host que nunca reportó no cuenta como caído.

En **Monitoreo**, el host sale "Sin reportar" y la caída aparece en **Alertas activas**. La columna **Disp. 30 d** es el porcentaje de los últimos 30 días (desde que se creó el host, si es más nuevo) en que el host reportó. Las caídas se guardan en `host_outages` y las cerradas se purgan como las alertas resueltas. Tras reiniciar el panel, espera ese mismo tiempo antes de revisar, para dar tiempo a los agentes a volver a mandar.

## Reportes

En **Seguridad > Reportes**, con filtros de fechas (días completos en la zona horaria del navegador), severidad mínima, host y estado:

- **CSV** (`GET /api/v1/security-events/export.csv`): una fila por evento con fecha (ISO 8601 con zona), host, tipo, severidad, estado, IP, país, ciudad, acción sugerida, respuesta, quién la decidió y cuándo, análisis de la IA e id. En UTF-8 con BOM para Excel; las celdas que empiezan con `=`, `+`, `-` o `@` llevan un apóstrofo delante para que Excel no las ejecute como fórmula. Hasta 50 000 eventos.
- **PDF** (`GET /api/v1/security-events/export.pdf`): resumen por severidad y tipo, disponibilidad de cada host en el periodo y la tabla de eventos (hasta 2000; el CSV trae todos).
- **Reporte de incidente en PDF** (`GET /api/v1/security-events/{id}/report.pdf`, botón **Reporte PDF** de cada alerta): identificación, evidencia, señales, intentos de la misma IP en el mapa de ataques, análisis de la IA, respuesta (acción, quién aprobó o descartó y cuándo, resultado del agente), línea de tiempo y otros eventos de la misma IP.

Los parámetros son `since` y `until` (`AAAA-MM-DD`), `min_severity` (`info`, `warning`, `critical`), `host_id`, `status` y `tz` (zona IANA, como `America/Santiago`; sin ella, UTC). Los puede descargar cualquier rol, incluido solo lectura. Los PDF se generan con [ReportLab](https://www.reportlab.com/) (BSD) y la fuente Helvetica del propio PDF.

Para generar eventos críticos de prueba y su evidencia en un laboratorio, ver [PRUEBAS.md](PRUEBAS.md).

## Mapa de ataques

En **Seguridad > Ataques en vivo**, con la idea del [Attack Map de T-Pot](https://github.com/telekom-security/t-pot-attack-map) (código propio: el de T-Pot es GPL-3.0). Cuenta cada **intento**, no cada evento (un evento de fuerza bruta agrupa muchos intentos):

| Servicio | Qué cuenta |
|---|---|
| SSH | cada login fallido o con usuario inexistente |
| Proxmox | cada login fallido en la web (puerto 8006) |
| WAF | cada petición que superó el umbral de OWASP CRS; "Bloqueado (403)" o "Llegó a la app" según el modo |
| Web | cada petición a una ruta de escáner (`/.env`, `/wp-login.php`...) en los logs de acceso |

Arriba, los intentos del último minuto, la última hora y las últimas 24 horas, los bloqueados por el WAF y las IPs distintas. El mapa pinta cada origen de la última hora con el color de su servicio (el tamaño crece con la cantidad) y, en vivo, un arco desde el origen hasta tu servidor. Abajo, las IPs y países que más atacan en 24 horas y la lista de intentos en vivo (hora, IP, país, host, servicio, qué intentó y resultado). Los datos llegan por Server-Sent Events (`/api/v1/attack-map/stream`).

Las IPs de Cloudflare o de un túnel no se cuentan: su ubicación no es la del atacante. Las IPs privadas o reservadas se cuentan pero sin ubicación. Los intentos se guardan en la tabla `attack_hits` y se purgan como las peticiones HTTP (`RETENTION_REQUESTS_DAYS`).

Para los arcos hace falta saber dónde está tu servidor: si su IP (campo IP al crearlo) es pública se geolocaliza; si está detrás de NAT o de un túnel, indica la ubicación en **Configuración > Mapa de ataques > Ubicación de tus servidores** (`ATTACK_MAP_HOME`, como `-33.45,-70.66`).

La geolocalización usa la base gratuita GeoLite2 de MaxMind, en el propio servidor (sin consultas externas). Los mapas base son de Esri (World Dark Gray Canvas) y las banderas de [flag-icons](https://github.com/lipis/flag-icons) (MIT), cargadas desde jsDelivr.

## IA: Ollama local o Claude

Por defecto todo pasa por Ollama, en el propio servidor (`AI_BACKEND=ollama`, modelo `qwen2.5:3b`). Con una API key de Anthropic se puede usar Claude como motor.

Cada respuesta de Ollama se valida antes de guardarse:

- se rechaza si llega al tope de 512 tokens sin terminar;
- se rechaza si trae texto en otros alfabetos;
- se rechaza si cita CVEs o versiones que no están en los datos de OSV.

Si una respuesta se rechaza, se pide de nuevo una vez. Si vuelve a fallar, se guarda un texto fijo marcado "generada sin IA", que se reintenta en el escaneo siguiente.

La caché de prompts en RAM de llama-server está desactivada (`LLAMA_ARG_CACHE_RAM=0` en `docker-compose.yml`): en las pruebas, entradas corruptas de esa caché hacían que el modelo devolviera basura para un mismo prompt hasta reiniciar Ollama.

## Auditoría de la IA local con Claude Code (MCP)

`tools/mcp_audit/server.py` es un servidor MCP que corre en el equipo del administrador, el que tiene Claude Code con su suscripción: no necesita API key de Anthropic. Solo usa la biblioteca estándar de Python.

1. **Informe:** `obtener_informe` trae un lote de textos de la IA local sin auditar (`vulnerabilidades`, `eventos` o `informes`) con los datos para juzgarlos. Lo arma el código, no la IA.
2. **Auditoría:** Claude los revisa con los criterios que trae la herramienta.
3. **Correcciones:** `enviar_auditoria` guarda un veredicto por item. Las correcciones reemplazan el texto y se marcan "corregida por Claude"; el servidor rechaza las que citen versiones o CVEs que no están en los datos.
4. **Reglas:** Claude puede dejar reglas cortas (hasta 50 activas) que la IA local agrega a sus prompts. Así mejora sin reentrenar el modelo.

**Datos minimizados**, pensando en la Ley 21.719 de Chile (no es una opinión legal):

- los servidores van como H1, H2…, sin nombres ni IPs;
- las IPs de origen van como seudónimos estables (`IP-3fa9c1`, HMAC con una clave del servidor);
- de la fuerza bruta SSH solo va cuántos usuarios se probaron y si fue `root`, nunca los nombres;
- no van user-agents, y las líneas de comando y rutas van sin IPs, correos ni nombres de `/home`.

Al guardar una corrección, los alias vuelven a ser el nombre y la IP reales.

**Activar:** el paso a paso para Claude Code y Claude Desktop (token, registro, certificado de la CA, uso y problemas frecuentes) está en la [guía del servidor MCP](MCP.md).

Variables que lee `server.py`: `SHINJI_SOC_URL` (por defecto `https://localhost:8000` con la CA de `certs/ca.crt` si el `.env` tiene `SERVER_TLS=true`, si no `http://localhost:8000`), `SHINJI_SOC_AUDIT_TOKEN` (si no está, la toma de `AUDIT_API_TOKEN` en el `.env` de la carpeta del panel, `/opt/shinji-soc`) y `SHINJI_SOC_CA_FILE` (opcional, certificado raíz de una CA propia; con Cloudflare Tunnel no hace falta).

## Configuración desde el panel

**Configuración** (solo super admin) edita lo que antes había que cambiar en el `.env`: IA, auditoría, MaxMind, notificaciones, umbrales de detección, intervalos, retención, respaldos y sesiones.

- **Escritura:** reescribe el mismo `.env`, montado en el contenedor como `/config/.env`, conservando comentarios y orden, y aplica cada valor sin reiniciar.
- **Seguridad:** guardar pide el código MFA. Las claves nunca vuelven al navegador: solo si están configuradas y sus últimos 4 caracteres.
- **Solo en el `.env`:** `POSTGRES_*`, `DATABASE_URL` y `OLLAMA_HOST`. Mal puestos dejan la plataforma sin base de datos o sin IA, y no se podrían arreglar desde la propia página.

### Tema del panel

**Configuración > Apariencia > Tema del panel** (`UI_THEME`) cambia cómo se ve el panel para todos los usuarios, también en el inicio de sesión. No cambia lo que muestra ni cómo funciona. Al guardar, la página se recarga con el tema nuevo.

- **Clásico** (`clasico`, por defecto): el de siempre, oscuro con acento azul.
- **Evangelion** (`evangelion`): inspirado en los rótulos y las pantallas de la serie. Fondo negro con cuadrícula, títulos en una Mincho gruesa comprimida con el nombre de la sección en japonés, etiquetas y botones en mayúsculas estrechas, naranja para lo que se puede tocar, rojo de emergencia lleno para lo crítico y verde lima para lo que está bien. Esquinas rectas y una esquina naranja en cada panel.

El tema Evangelion es una hoja de estilos aparte (`server/app/static/css/theme-evangelion.css`) que se carga solo si está elegido, junto con sus fuentes de Google Fonts (Shippori Mincho B1 y Archivo Narrow). La serie usa Matisse EB, una fuente comercial de Fontworks, así que no se incluye. No usa logos ni marcas de la serie.

## Notificaciones

Por Telegram, ntfy o correo (SMTP); un canal sin datos no se usa. Avisan:

- eventos de seguridad desde la severidad elegida (por defecto, solo críticos), salvo los de procesos conocidos; los del propio host (puertos, conexiones, procesos, sudo, su, cuentas, grupos, servicios) salen con el análisis de la IA ([quién lo hizo](#conexiones-del-host));
- hosts sin reportar y su vuelta ([disponibilidad](#disponibilidad-host-sin-reportar));
- alertas de métricas;
- vulnerabilidades nuevas con solución publicada (un mensaje por escaneo);
- respaldos atrasados (como máximo una vez al día).

Se manda como máximo un aviso por tipo de evento y servidor cada 10 minutos. Los mensajes salen a servicios externos, así que por defecto no incluyen la IP de origen. En el ntfy.sh público, cualquiera que sepa el nombre del tema lee los mensajes.

## Retención de datos

Una purga diaria borra lo que crece sin límite (la primera, 10 minutos después de arrancar). Se ajusta en **Configuración > Retención de datos**, que muestra el tamaño de cada tabla y tiene el botón **Aplicar ahora**.

| Datos | Por defecto |
|---|---|
| Métricas de los servidores | 30 días (los gráficos llegan hasta 30) |
| Peticiones HTTP e intentos de inicio de sesión | 7 días |
| Eventos de seguridad cerrados | 365 días (los abiertos no se borran) |
| Alertas, comandos, vulnerabilidades resueltas y caídas terminadas | 90 días |

Las métricas de más de 7 días se comprimen con el columnstore de TimescaleDB y se borran por bloques con `drop_chunks`.

## Respaldos

El contenedor `backup` hace `pg_dump -Fc` cada `BACKUP_INTERVAL_HOURS` (24) en `backups/` y conserva los últimos `BACKUP_KEEP` (14). Usa la misma imagen que la base, así que su `pg_dump` es de la misma versión: es el [método que indica TimescaleDB](https://docs.timescale.com/self-hosted/latest/backup-and-restore/logical-backup).

`scripts/restore_backup.sh` pide confirmación, guarda un respaldo del estado actual (`pre-restore-*.dump`), recrea la base con `timescaledb_pre_restore()`, `pg_restore` y `timescaledb_post_restore()`, y vuelve a levantar todo. Un respaldo se restaura con la misma versión de TimescaleDB con la que se hizo.

## Cuentas, sesiones y MFA

- Contraseñas con argon2id; MFA por TOTP (RFC 6238, 6 dígitos, 30 s, se acepta el código anterior y el siguiente). Cada código sirve una sola vez: el panel guarda el último paso de 30 s usado por la cuenta (`mfa_last_step`) y rechaza ese y los anteriores, así que un código visto por encima del hombro o capturado no se puede reusar.
- 10 códigos de respaldo de un solo uso por cuenta, guardados con argon2. Solo reemplazan al código en el inicio de sesión.
- Sesión en una cookie firmada (`itsdangerous`), `HttpOnly` y `SameSite=Lax`, de 24 h por defecto. Es `Secure` sola cuando se entra por HTTPS (también detrás de Cloudflare, por `X-Forwarded-Proto` o `CF-Visitor`), o siempre con "Cookies solo por HTTPS".
- Cada cuenta tiene un contador de sesiones (`session_epoch`) que va dentro de la cookie. Cerrar sesión, cambiar la contraseña o el MFA, un reseteo de acceso y desactivar la cuenta lo suben: las cookies anteriores de esa cuenta dejan de valer en todos los dispositivos.
- 5 intentos fallidos (contraseña, código o código de respaldo) bloquean la cuenta 5 minutos. Además, 20 fallos desde una misma IP en 10 minutos la frenan (HTTP 429), aunque cambie de usuario. La IP es la de la conexión; `CF-Connecting-IP` solo se toma si la conexión llega desde una red privada (el contenedor `cloudflared`), para que no se pueda inventar desde afuera.
- Un usuario que no existe tarda lo mismo que una contraseña incorrecta (se verifica contra un hash de relleno), para que no se pueda averiguar qué usuarios existen por el tiempo de respuesta.
- Las API keys de los agentes se guardan como SHA-256: la key solo se muestra al crear el servidor. Las de instalaciones anteriores se convierten al arrancar.

## Protecciones del panel web

- **HTTPS desde la instalación** (`SERVER_TLS=true`): uvicorn sirve TLS en el puerto 8000 con el certificado de `certs/server/`, firmado por la CA propia de la instalación que crea `scripts/tls_cert.sh` (EC P-256; CA de 10 años, certificado de 825 días con `localhost`, el nombre del equipo, sus IPv4 y `TLS_EXTRA_NAMES`). `update.sh` lo renueva cuando faltan menos de 30 días o cambian los nombres; un certificado que no firmó esa CA no se toca. La clave de la CA no entra al contenedor. El panel publica la CA en `GET /ca.crt` para importarla en el navegador y para los agentes, que la fijan por su huella SHA-256. En el mismo puerto, `app/serve.py` mira el primer byte de cada conexión (un saludo TLS empieza con `0x16`) y atiende también HTTP, por donde solo pasan las peticiones con `X-API-Key` (agentes), con `X-Audit-Token` (MCP), `/ca.crt` y las que llegan por HTTPS a través de un proxy (`X-Forwarded-Proto` o `CF-Visitor`); el resto recibe un `308` a `https://`. Así, activar HTTPS no corta a los agentes instalados con `http://`: `GET /api/v1/agent/version` les informa la huella de la CA (`https_ca_sha256`) y su actualización automática se pasa a `https://` cuando la conexión con esa CA funciona.
- **Activar HTTPS desde el panel** (`POST /api/v1/config/tls/enable`, superadmin con código MFA): el panel deja `server/data/requests/https.request` y la unidad `shinji-soc-requests.path` corre `scripts/panel_requests.sh` como root. El script no lee el contenido del archivo, solo que exista, y deja el resultado en `https.status`.
- **HSTS** (`Strict-Transport-Security: max-age=15552000`) solo en respuestas por HTTPS, sin `includeSubDomains`, para no afectar otros servicios del dominio.
- **Content-Security-Policy** en cada página: los scripts solo se ejecutan desde el propio panel, las CDN de las bibliotecas (jsDelivr y unpkg) y los bloques del panel que llevan el nonce de esa respuesta, distinto en cada carga. Sin `unsafe-inline` ni `eval` en `script-src`; `object-src 'none'`, `base-uri 'none'`, `form-action 'self'` y `frame-ancestors 'none'`. Las conexiones (`connect-src`) solo van al propio panel.
- **Origen de las peticiones (CSRF):** un `POST`, `PUT`, `PATCH` o `DELETE` con `Origin` o `Referer` de otro sitio recibe 403, además de la cookie `SameSite=Lax`. Los agentes, el servidor MCP y los scripts que no mandan esas cabeceras no se ven afectados.
- **Otras cabeceras:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`, `Permissions-Policy` sin cámara, micrófono, ubicación, pagos ni USB, `Cross-Origin-Opener-Policy` y `Cross-Origin-Resource-Policy: same-origin`, y `Cache-Control: no-store` en todo lo que no es `/static/`, para que el navegador no guarde datos del panel en disco.
- **Sin superficie de más:** la documentación automática de la API (`/docs`, `/redoc`, `/openapi.json`) está apagada, y el servidor no anuncia su nombre ni versión.
- **Contenedor del panel** sin capacidades de Linux (`cap_drop: ALL`) y con `no-new-privileges`: un fallo en el panel no puede escalar dentro del contenedor.
- Resetear el acceso de una cuenta genera una contraseña temporal y una clave MFA nueva.
- No hay recuperación de contraseña por correo: un admin resetea el acceso desde **Usuarios**.

## Usar la API desde scripts

No hay una API key fija para personas: se inicia sesión con usuario, contraseña y código, y se reusa la cookie.

```bash
# 1. Usuario y contraseña: devuelve pending_token (stage "mfa")
curl -c cookies.txt -X POST https://panel.tudominio.com/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "tu_usuario", "password": "tu_contrasena"}'

# 2. Código de la app
curl -c cookies.txt -b cookies.txt -X POST https://panel.tudominio.com/api/v1/auth/mfa/verify \
  -H "Content-Type: application/json" \
  -d '{"pending_token": "EL_PENDING_TOKEN", "code": "123456"}'

# 3. Desde ahí, con la cookie
curl -b cookies.txt https://panel.tudominio.com/api/v1/hosts
curl -b cookies.txt "https://panel.tudominio.com/api/v1/security-events?status=open"
curl -b cookies.txt https://panel.tudominio.com/api/v1/vulnerabilities
```

Sin Cloudflare Tunnel, cambia la dirección por `https://IP_DEL_SERVIDOR:8000` y agrega `--cacert ca.crt` (la CA de `/ca.crt`) a cada `curl`. Los agentes se autentican aparte, con la API key de cada servidor en la cabecera `X-API-Key`.

## Actualizar versiones

Shinji SOC en sí se actualiza con `scripts/update.sh`, a mano o cada hora con el temporizador de `scripts/install_auto_update.sh` (ver el [manual de instalación](INSTALACION.md#8-actualización-automática)). Los agentes se actualizan solos hasta la versión del panel: el panel informa el hash de su `agent/install.sh` (`GET /api/v1/agent/version`, con la API key del agente) y cada agente instala el de GitHub solo si coincide ([guía del agente](AGENTE.md#actualización-automática)). Las imágenes de terceros se actualizan a mano:

Las imágenes tienen versión fija: `ollama/ollama:0.40.16`, `timescale/timescaledb:2.32.0-pg16` y `cloudflare/cloudflared:2026.10.7`. Con `latest`, cualquier `docker compose pull` cambiaba el motor de la IA o de la base sin aviso. Actualiza de a una:

**Ollama:** cambia el tag en `docker-compose.yml`, corre `docker compose pull ollama && docker compose up -d ollama` y revisa que no aparezcan "Respuesta de IA invalida" en `docker compose logs server`. Si empeora, vuelve al tag anterior.

**TimescaleDB:**

1. Haz un respaldo.
2. Cambia el tag en los servicios `db` y `backup`, con la misma versión en los dos.
3. Corre `docker compose pull db backup && docker compose up -d db backup`.
4. Actualiza la extensión, que no se actualiza sola:

   ```bash
   docker compose exec db psql -U shinjisoc -d shinjisoc -c "ALTER EXTENSION timescaledb UPDATE;"
   ```

   (con el usuario y la base de tu `.env`).

**Dependencias de Python:** también tienen versión fija, en `server/requirements.txt` y `agent/requirements.txt`. Para ver si alguna tiene vulnerabilidades conocidas, consulta cada `paquete==versión` en [OSV.dev](https://osv.dev) (ecosistema PyPI), incluidas las que se instalan como dependencia de otra: `docker compose exec server pip freeze` las lista. Después de cambiar una versión, corre los tests ([Tests](#tests)).

No hay sistema de migraciones de esquema: al arrancar se crean las tablas nuevas y se agregan las columnas nuevas conocidas. Antes de actualizar, haz un respaldo.

## Desarrollo

`docker-compose.yml` es el modo producción: el código va dentro de la imagen. Para desarrollar, con el código montado y recarga automática al editar:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d
```

Para no escribir los dos `-f`, copia el contenido de `docker-compose.dev.yml` a `docker-compose.override.yml` (no se versiona; Compose lo carga solo).

**Si cambias el agente** (cualquier archivo de `agent/`), regenera `install.sh` antes de hacer commit, porque el contenido embebido no se actualiza solo:

```bash
cd agent && bash _build_install.sh
```

## Tests

```bash
bash scripts/run_tests.sh
```

Usan `unittest` (biblioteca estándar). Los del servidor corren dentro de su contenedor y los del agente con el Python del equipo. Cubren sobre todo errores que aparecieron contra servidores reales: versiones de otra release de Debian, paquetes fuente y binarios, datos inventados por la IA, minimización de datos para la auditoría, escritura del `.env`, roles, códigos de respaldo, parseo de inicios de sesión SSH y Proxmox, e importación de todos los módulos. Los flujos que necesitan la base de datos completa (escaneo de punta a punta) se probaron a mano.

## Simulación de ataques

Para un laboratorio real (ataques desde otra máquina y eventos en el propio host), ver [PRUEBAS.md](PRUEBAS.md) y `tools/lab/`.

Para probar el mapa y la detección sin un ataque real, `server/scripts/simulate_attack.py` crea un servidor ficticio ("Simulacion de ataques") y le manda, por la API del agente, escaneos web y fuerza bruta SSH/Proxmox desde IPs públicas de otros países elegidas al azar en la base GeoLite2. No sale tráfico hacia esas IPs ni se toca ningún servidor real.

```bash
docker compose exec -d server sh -c "python -m scripts.simulate_attack >> /tmp/attack-sim.log 2>&1"
docker compose exec server python -m scripts.simulate_attack --stop
docker compose exec server python -m scripts.simulate_attack --clean
```

`--stop` detiene el bucle y `--clean` además borra el servidor ficticio y sus datos. Cada oleada pide resúmenes a la IA, así que Ollama trabaja más mientras corre.

## Limitaciones conocidas

- La detección cuenta eventos en ventanas de tiempo: puede haber falsos positivos con tráfico legítimo raro, y no detecta ataques más sofisticados.
- Los logs web tienen que estar en formato *combined*.
- La vigilancia de procesos usa una lista fija de binarios sospechosos: una aplicación que lanza procesos legítimamente puede generar falsos positivos. Por eso terminar un proceso siempre requiere aprobación; lo único automático es el bloqueo corto de IPs en ataques claros.
- Detrás de un túnel o un proxy (Cloudflare, por ejemplo), el tráfico entra desde la IP del túnel: bloquear la IP real del visitante en el firewall del host no lo frena. Ahí corta el WAF en modo bloqueo.
- Los agentes toman el tope de 1 semana al actualizarse (cada hora, ver [AGENTE.md](AGENTE.md#actualización-automática)). Hasta entonces el jail mantiene el `bantime` anterior, 1 hora: un bloqueo más largo se suelta a la hora aunque el panel lo muestre activo.
- El escaneo de vulnerabilidades necesita saber la versión de Debian del servidor; sin ella, ese servidor no se escanea, para no comparar contra la release equivocada.
- La IA local es un modelo de 3B parámetros: sus textos se validan, pero pueden ser imprecisos. Los datos (CVE, versiones) siempre vienen de OSV.
- De cada evento se guarda quién lo aprobó, descartó o marcó como conocido y cuándo, pero no hay un registro de auditoría general de las acciones en el panel.
- Los logins fallidos de iTop no se detectan por separado: iTop no los distingue en el log de Apache (ver [PRUEBAS.md](PRUEBAS.md#límites-conocidos)).
- Pensado para infraestructura propia. Si el panel se expone a internet, que sea por Cloudflare Tunnel (u otro proxy con certificado público), con el puerto 8000 cerrado a la red (`SERVER_BIND=127.0.0.1`).
- Las bibliotecas del navegador (Chart.js, Leaflet, la del código QR, las banderas) se cargan desde jsDelivr y unpkg, que la Content-Security-Policy permite. Si una de esas CDN sirviera código alterado, se ejecutaría en el panel.
- El límite de intentos por IP vive en la memoria del servidor: se reinicia cuando se reinicia el contenedor.
