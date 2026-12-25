# Shinji SOC

**Monitoreo y centro de operaciones de seguridad (SOC) autoalojado para tus propios servidores, con IA local.**

[English](README.en.md) · [Instalación](docs/INSTALACION.md) · [Agente](docs/AGENTE.md) · [WAF](docs/WAF.md) · [MCP con Claude](docs/MCP.md) · [Manual de MFA](docs/MFA.md) · [Referencia técnica](docs/REFERENCIA.md)

Shinji SOC vigila servidores Linux (Debian, Ubuntu, Proxmox VE) desde un panel web que corre en tu propia infraestructura. Un agente liviano en cada servidor manda métricas, logs de acceso, inicios de sesión e inventario de paquetes. El servidor detecta ataques, busca vulnerabilidades y usa una IA que corre en el mismo equipo para explicar qué pasó y qué hacer. Ningún dato sale de tu red salvo que lo decidas.

## Qué hace

- **Monitoreo y disponibilidad:** CPU, memoria, disco y red de cada servidor, con reglas de alerta por umbral. Un servidor que deja de reportar 3 minutos avisa como crítico, y el panel muestra su disponibilidad de los últimos 30 días.
- **Detección de intrusos:** escaneos de rutas web, flood HTTP, fuerza bruta por SSH y en la web de Proxmox, inicios de sesión después de varios fallos, procesos sospechosos en cuentas de servicio (posibles webshells), puertos nuevos en escucha, conexiones salientes raras (posibles *reverse shells*) conexiones a redes maliciosas conocidas (lista DROP de Spamhaus) y accesos a rutas protegidas (como el instalador `/setup` de iTop). Reconoce Cloudflare y los túneles: usa la IP real del visitante y nunca propone bloquear la de un proxy.
- **WAF opcional:** nginx con ModSecurity y las reglas OWASP CRS entre el túnel de Cloudflare y cada aplicación, con un comando (`shinji-soc-waf`). Arranca en modo solo detección; lo que detecta llega al panel. Ver la [guía del WAF](docs/WAF.md).
- **SIEM:** recolecta eventos de logs web, WAF, journal (`sudo`, `su`, cuentas nuevas, grupos con privilegios, servicios caídos), conexiones y métricas; los normaliza y los correlaciona entre fuentes (por ejemplo, un login SSH desde una IP que antes atacó la web, o una cuenta con privilegios creada justo después de un login sospechoso).
- **Reportes:** listado de eventos en CSV o PDF, filtrado por fechas, severidad, host y estado, con la disponibilidad de cada servidor; y un reporte en PDF de cada incidente con evidencia, análisis, quién respondió y línea de tiempo. Ver la [guía de pruebas](docs/PRUEBAS.md).
- **Respuesta con aprobación:** cada evento trae una acción sugerida (bloquear la IP con fail2ban o terminar el proceso) que aprueba un administrador. Los bloqueos tienen duración (5 min a 1 semana) y suben de escalón si la IP reincide. Los ataques claros (fuerza bruta, escaneos, rutas protegidas) se bloquean solos, solo 5 min.
- **Mapa de ataques en vivo:** cada intento (login fallido por SSH o en Proxmox, petición detectada por el WAF, ruta de escáner) con su país, coloreado por servicio, con contadores de 1 minuto, 1 hora y 24 horas, ranking de IPs y países y una lista en vivo, al estilo del Attack Map de T-Pot. Usa la base gratuita GeoLite2 de MaxMind, en el propio servidor.
- **Quién abrió cada puerto:** para un puerto nuevo o una conexión saliente rara, el agente dice qué programa fue, qué servicio de systemd o qué sesión SSH lo lanzó, qué usuario había iniciado sesión y de qué paquete es. La IA recomienda con eso, y la notificación sale después de su análisis. Un programa que normalmente abre puertos se marca como **proceso conocido**: sus eventos quedan como info en el historial, sin avisar.
- **Vulnerabilidades:** cruza los paquetes instalados contra [OSV.dev](https://osv.dev) y separa lo que tiene parche de lo que no.
- **IA local:** Ollama (`qwen2.5:3b`) explica eventos, alertas y vulnerabilidades en lenguaje simple, sin GPU ni servicios externos. Claude es opcional.
- **Auditoría con Claude (MCP):** un servidor MCP permite que Claude Code o Claude Desktop revisen y corrijan los textos de la IA local con tu plan de Claude (sin API key de Anthropic) y con datos minimizados. Ver la [guía del servidor MCP](docs/MCP.md).
- **Notificaciones:** Telegram, ntfy o correo.
- **Cuentas con MFA obligatorio (TOTP):** segundo factor con una app de autenticación (códigos TOTP de 6 dígitos, RFC 6238, cada uno de un solo uso); roles super admin, admin y solo lectura; códigos de respaldo de un solo uso.
- **Seguro desde la instalación:** HTTPS con una CA propia de la instalación desde el primer arranque, con renovación automática; Content-Security-Policy con nonce, protección contra CSRF, HSTS, límite de intentos por IP, cerrar sesión en todos los dispositivos y API keys guardadas con hash ([detalle](docs/REFERENCIA.md#protecciones-del-panel-web)).
- **Operación:** el servidor del panel se vigila a sí mismo desde la instalación; publicación con Cloudflare Tunnel (sin abrir puertos), actualización automática desde GitHub del panel y de los agentes (que siguen la versión del panel), respaldos automáticos, retención de datos y configuración desde el propio panel, con un tema visual opcional inspirado en Evangelion.

## Requisitos

- **Servidor:** Ubuntu 22.04, 24.04, 26.04 o 26.10, o Debian 12 o 13, con `systemd`; 6 GB de memoria libres para Docker, 20 GB de disco y 4 núcleos. No hace falta GPU. Docker Engine y Docker Compose v2 los instala el instalador (Podman no sirve).
- **Para publicarlo (opcional):** una cuenta gratuita de Cloudflare con un dominio.
- **Servidores vigilados:** Debian, Ubuntu o derivados con `systemd`, y acceso como root.

## Inicio rápido

Como root (o con `sudo`), el panel queda en `/opt/shinji-soc`:

```bash
apt update && apt install -y git
git clone https://github.com/Andy1218100/Shinji-SOC.git /opt/shinji-soc
bash /opt/shinji-soc/scripts/install.sh
```

El instalador instala lo que falta (Docker Engine y Docker Compose v2) y quita lo que choca con Docker, como `podman-docker` o el Compose v1, mostrando antes lo que va a quitar. Comprueba los requisitos, pide la contraseña de la base de datos (Enter genera una al azar) y genera la clave de las sesiones. Crea el certificado HTTPS, levanta el panel, descarga el modelo de IA, instala el agente en el mismo servidor para que se vigile a sí mismo, ofrece la actualización automática y muestra el código de instalación y la huella del certificado. Lo demás se configura después en el panel. Detalle en [Instalar el servidor](docs/INSTALACION.md#3-instalar-el-servidor).

Abre `https://IP_DEL_SERVIDOR:8000` (el navegador avisa del certificado hasta que importes la CA de la instalación: [cómo](docs/INSTALACION.md#7-certificado-https)), escribe el código de instalación, crea la cuenta super admin y activa el MFA con tu teléfono. Después agrega tus servidores desde **Monitoreo > + Nuevo host**: el panel muestra el comando exacto para correr `agent/install.sh` en cada uno.

Para publicarlo en tu dominio con HTTPS, crea un túnel en Cloudflare y pon su token en el `.env` (`COMPOSE_PROFILES=cloudflare` y `CLOUDFLARE_TUNNEL_TOKEN`). Si no activaste la actualización automática al instalar: `sudo bash scripts/install_auto_update.sh`. Si ya lo tenías instalado en otra carpeta, `sudo bash scripts/move_to_opt.sh` lo mueve a `/opt/shinji-soc` sin perder la base. El paso a paso completo, con los agentes y la solución de problemas, está en el [manual de instalación](docs/INSTALACION.md).

### Agente: instalar y desinstalar

En cada servidor Linux que quieres vigilar, como root (la API key la muestra el panel una sola vez, al crear el servidor):

```bash
curl -fsSL https://raw.githubusercontent.com/Andy1218100/Shinji-SOC/main/agent/install.sh -o /tmp/install.sh
sudo bash /tmp/install.sh https://panel.tudominio.com LA_API_KEY
```

Sin Cloudflare Tunnel, copia el comando que muestra el panel: descarga la CA de la instalación, comprueba su huella e instala el agente con ella. El agente se actualiza solo cada hora hasta la versión que tenga el panel ([actualización automática](docs/AGENTE.md#actualización-automática)); `sudo shinji-soc-agent-update --estado` muestra su versión. Para quitar el agente y todo lo que instaló (servicio, usuario, sudoers, jail de fail2ban y los permisos de lectura dados desde el panel):

```bash
sudo shinji-soc-uninstall --dry-run   # muestra lo que haría
sudo shinji-soc-uninstall             # pide escribir QUITAR
```

Después borra el servidor del panel (**Monitoreo** > el servidor > **Eliminar**). Todo el detalle está en la [guía del agente](docs/AGENTE.md).

### WAF: paso a paso

El WAF es opcional y se instala en el servidor donde corre la aplicación web (y `cloudflared`). Los comandos `shinji-soc-waf` van en ese servidor, como root; los `curl` de prueba de los pasos 5 y 7, en cualquier equipo. Todo el detalle está en la [guía del WAF](docs/WAF.md).

**0. Antes: panel y agente al día.** En el servidor del panel, `sudo bash /opt/shinji-soc/scripts/update.sh` (o espera la actualización automática). Con la actualización automática del agente, en la hora siguiente el agente se pone en la misma versión; si es un agente instalado antes del 28 de noviembre de 2026, reinstálalo una vez: descarga el `install.sh` nuevo (ver arriba) y corre

```bash
sudo bash -c '. /opt/shinji-soc-agent/.env && bash /tmp/install.sh "$SHINJI_SOC_SERVER_URL" "$SHINJI_SOC_API_KEY" "${SHINJI_SOC_CA_FILE:-}"'
```

Deja instalado el comando `shinji-soc-waf`.

**1. Instalar el WAF.** Queda en modo solo detección: registra los ataques sin bloquearlos.

```bash
sudo shinji-soc-waf instalar
```

**2. Ver dónde está la aplicación hoy.** En Cloudflare, abre tu túnel, pestaña **Routes**, la *Published application* de la aplicación: su **Service URL** (por ejemplo `http://localhost:8080`) es el destino del paso siguiente.

**3. Poner el WAF delante de la aplicación.** Elige un nombre y un puerto libre para el WAF (aquí `amp` y `8081`) y prueba que responda igual que la aplicación:

```bash
sudo shinji-soc-waf agregar amp 8081 http://127.0.0.1:8080
curl -s -o /dev/null -w "%{http_code}\n" -H "Host: app.tudominio.com" http://127.0.0.1:8081/
```

**4. Pasar las visitas por el WAF.** En Cloudflare, cambia la **Service URL** de esa aplicación a `http://127.0.0.1:8081` y comprueba en el navegador que la aplicación funciona igual.

**5. Probar la detección.** Desde cualquier equipo:

```bash
U=https://app.tudominio.com
curl -s -o /dev/null -w "%{http_code}\n" "$U/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
curl -s -o /dev/null -w "%{http_code}\n" "$U/?f=../../../../etc/passwd"
curl -s -o /dev/null -w "%{http_code}\n" "$U/?q=%3Cscript%3Ealert(1)%3C/script%3E"
```

En modo detección responden lo de siempre (por ejemplo `200`). En **Seguridad** aparece un evento "Ataque web (WAF)" con la IP pública de ese equipo. Descártalo: es tu propia IP.

**6. Esperar unos días en detección.** Usa la aplicación como siempre. Si aparecen eventos del WAF con tu IP mientras la usabas normalmente, son falsos positivos: anota los números de regla del evento y exclúyelos (paso 9).

**7. Activar el modo bloqueo.** Desde el panel: **Monitoreo** > el servidor > botón **Pasar a bloqueo** (pide tu código MFA). O en el servidor:

```bash
sudo shinji-soc-waf modo bloqueo
```

Comprueba que el ataque recibe `403` y la portada sigue en `200`, y que el `403` lo da tu WAF (`nginx`) y no Cloudflare:

```bash
curl -s -o /dev/null -w "%{http_code}\n" "https://app.tudominio.com/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"
curl -s -o /dev/null -w "%{http_code}\n" "https://app.tudominio.com/"
curl -s "https://app.tudominio.com/?id=1%27%20UNION%20SELECT%20password%20FROM%20users--" | grep -io "nginx\|cloudflare" | head -1
```

**8. Quitar el modo bloqueo.** Si la aplicación deja de funcionar bien, vuelve a solo detección. Es inmediato y no corta las conexiones abiertas. Desde el panel, sin SSH: **Monitoreo** > el servidor > botón **Volver a solo detección** (pide tu código MFA). O en el servidor:

```bash
sudo shinji-soc-waf modo deteccion
sudo shinji-soc-waf estado      # confirma "Modo: deteccion"
```

**9. Corregir un falso positivo.** Agrega la regla a `/etc/shinji-soc-waf/exclusiones.conf` (por ejemplo `SecRuleRemoveById 942100`) y recarga con el modo que estés usando (`sudo shinji-soc-waf modo bloqueo` o `modo deteccion`).

**10. Quitar el WAF.** Primero, en Cloudflare, vuelve a poner la **Service URL** original de la aplicación. Después:

```bash
sudo shinji-soc-waf quitar amp       # solo ese sitio
sudo shinji-soc-waf desinstalar      # todo el WAF (deja nginx y los paquetes)
```

## Documentación

| Documento | Para qué |
|---|---|
| [Manual de instalación](docs/INSTALACION.md) | Instalar el servidor, configurar HTTPS, agregar servidores, respaldar, actualizar y desinstalar. |
| [Guía del agente](docs/AGENTE.md) | Instalar y desinstalar el agente en cada servidor que quieres vigilar, qué datos manda y cómo resolver problemas de conexión. |
| [WAF](docs/WAF.md) | Instalar el firewall de aplicaciones web opcional delante de tus sitios, pasarlo a modo bloqueo y resolver falsos positivos. |
| [Servidor MCP con Claude](docs/MCP.md) | Conectar Claude Code o Claude Desktop para auditar y corregir los textos de la IA local, con datos minimizados. Incluye una skill (`/conectar-shinji-soc-mcp`) que hace la conexión preguntando paso a paso. |
| [Manual de MFA](docs/MFA.md) | Para cada persona que usa el panel: primer ingreso, códigos de respaldo, cambio de teléfono. |
| [Referencia técnica](docs/REFERENCIA.md) | Cómo funciona cada parte, la API, la auditoría con Claude Code, desarrollo y limitaciones. |

## Limitaciones

- La detección es heurística (reglas y conteos), no un modelo de aprendizaje automático: puede tener falsos positivos y no detecta ataques sofisticados.
- Los logs web tienen que estar en formato *combined* de nginx/apache.
- La IA local es un modelo chico: sus textos se validan, pero los datos de vulnerabilidades siempre vienen de OSV, no de la IA.
- Está pensado para infraestructura propia. Si expones el panel a internet, hazlo solo por HTTPS.

Más detalles en la [referencia técnica](docs/REFERENCIA.md#limitaciones-conocidas).

## Licencia

[MIT](LICENSE) © 2026 andy
