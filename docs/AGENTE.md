# Guía del agente: instalar y desinstalar

El agente es el programa que se instala en cada servidor Linux que quieres vigilar. Manda al panel de Shinji SOC las métricas, los logs de acceso, los inicios de sesión y el inventario de paquetes, y ejecuta los bloqueos que apruebas en el panel. Siempre es el agente el que se conecta al panel, nunca al revés.

- [Requisitos](#requisitos)
- [Instalar](#instalar)
- [Comprobar que funciona](#comprobar-que-funciona)
- [Qué deja instalado y qué manda](#qué-deja-instalado-y-qué-manda)
- [Ajustes después de instalar](#ajustes-después-de-instalar)
- [Reinstalar, actualizar o cambiar la dirección del panel](#reinstalar-actualizar-o-cambiar-la-dirección-del-panel)
- [Pasar a HTTPS](#pasar-a-https)
- [Desinstalar](#desinstalar)
- [Problemas frecuentes](#problemas-frecuentes)

## Requisitos

- **Sistema:** Debian, Ubuntu o derivados, con `apt` y `systemd`. Probado en Proxmox VE 8 (Debian 13).
- **Acceso:** `root` o `sudo`.
- **Red:** el servidor tiene que poder llegar al panel: por internet a tu dominio, si lo publicaste con Cloudflare Tunnel, o por la red al puerto 8000.

El servidor donde corre el panel no hace falta agregarlo: el instalador del panel le instala su agente y aparece solo en **Monitoreo**.
- **Del panel:** una cuenta con rol admin, para crear el servidor y obtener su API key.

No hace falta preparar nada más: el instalador agrega lo que falte (`python3`, `python3-venv`, `python3-pip`, `sudo`, `fail2ban` y `acl`).

## Instalar

### 1. Crea el servidor en el panel

En **Monitoreo**, botón **+ Nuevo host**. Completa:

- **Nombre:** cómo se va a ver en el panel.
- **Hostname:** el nombre del servidor.
- **IP** (opcional): su IP pública. Sirve para dibujar en el mapa los arcos de los ataques hacia ese servidor.

Al guardarlo, el panel muestra **una sola vez** el comando de instalación, con la dirección del panel y la **API key** de ese servidor. Cópialo. Si lo pierdes, borra el servidor del panel y créalo de nuevo.

### 2. Lleva el instalador al servidor

`install.sh` es un solo archivo que trae el agente completo adentro. Elige una forma:

**Desde GitHub**, en el servidor que vas a vigilar:

```bash
curl -fsSL https://raw.githubusercontent.com/Andy1218100/Shinji-SOC/main/agent/install.sh -o /tmp/install.sh
```

Así obtienes la última versión publicada. Si tu panel es de una versión anterior, usa la otra forma, para que el agente y el panel sean de la misma versión.

**Desde tu copia del repositorio**, en el equipo donde clonaste Shinji SOC:

```bash
scp agent/install.sh root@servidor:/tmp/install.sh
```

### 3. Ejecuta el instalador

En el servidor que vas a vigilar, como root. Es el comando que mostró el panel, con la dirección pública del panel:

```bash
sudo bash /tmp/install.sh https://panel.tudominio.com LA_API_KEY
```

**Sin Cloudflare Tunnel**, con la dirección del panel en tu red (`https://IP_DEL_SERVIDOR:8000`), el comando que muestra el panel es más largo: primero descarga la CA de la instalación desde el panel, comprueba que su huella SHA-256 sea la que el panel conoce, y recién entonces instala el agente con esa CA como tercer argumento:

```bash
curl -fsSk https://IP_DEL_SERVIDOR:8000/ca.crt -o /tmp/shinji-soc-ca.crt && echo "HUELLA  /tmp/shinji-soc-ca.crt" | sha256sum -c --quiet && sudo bash /tmp/install.sh https://IP_DEL_SERVIDOR:8000 LA_API_KEY /tmp/shinji-soc-ca.crt
```

`HUELLA` es la del archivo `certs/ca.crt` del panel (`sha256sum certs/ca.crt` en el servidor del panel); el panel ya la pone en el comando. El `-k` de `curl` es solo para esa descarga: lo que asegura que la CA es la correcta es la comprobación de la huella. Si alguien en el medio la cambiara, `sha256sum` falla y el agente no se instala. El agente guarda la CA en `/opt/shinji-soc-agent/ca.crt` y verifica con ella cada conexión al panel.

**Panel con otro certificado que no es público** (por ejemplo, detrás de tu propio proxy con la CA de tu empresa): agrega al final la ruta del certificado raíz de esa CA, copiado antes al servidor. Con Cloudflare Tunnel no hace falta.

```bash
sudo bash /tmp/install.sh https://panel.interno LA_API_KEY /tmp/ca.crt
```

Con un panel por `http://` (instalaciones anteriores o `SERVER_TLS=false`), usa `http://IP_DEL_SERVIDOR:8000` y sin tercer argumento.

Tiene que ser `bash` (no `sh`). El instalador tarda uno o dos minutos: instala las dependencias, crea el usuario del agente y deja el servicio corriendo. Al final indica si fail2ban quedó activo; sin fail2ban, los bloqueos de IP desde el panel no funcionan.

## Comprobar que funciona

En el servidor:

```bash
systemctl status shinji-soc-agent
```

```bash
journalctl -u shinji-soc-agent -f
```

En el panel:

- en **Monitoreo**, el servidor aparece con métricas en menos de un minuto;
- su página muestra el informe del sistema (servicios, puertos, logs encontrados) en cuanto la IA lo termina;
- en **Vulnerabilidades** aparece su pestaña después del primer escaneo, que corre apenas llega el inventario de paquetes.

## Qué deja instalado y qué manda

### Archivos y permisos

| Qué | Dónde |
|---|---|
| Código del agente, su configuración y su API key (de root; el agente solo los lee) | `/opt/shinji-soc-agent` |
| Lo que escribe el agente (hasta dónde leyó cada log) | `/var/lib/shinji-soc-agent` |
| Servicio | `shinji-soc-agent` (systemd) |
| Usuario sin privilegios que lo ejecuta | `shinji-soc`, en el grupo `adm` para poder leer logs |
| Permisos acotados con `sudo` | `/etc/sudoers.d/shinji-soc-agent` |
| Jail de fail2ban para los bloqueos del panel (tope de 1 semana) | `/etc/fail2ban/jail.d/shinjisoc.conf` |
| Comando para desinstalarlo | `/usr/local/sbin/shinji-soc-uninstall` |
| Comando del WAF opcional | `/usr/local/sbin/shinji-soc-waf` |
| Actualización automática: comando, temporizador y configuración | `/usr/local/sbin/shinji-soc-agent-update`, `shinji-soc-agent-update.timer`, `/etc/default/shinji-soc-agent-update` |

El agente no corre como root. Con `sudo` solo puede hacer seis cosas: bloquear y desbloquear IPs en su jail de fail2ban, terminar un proceso, dar permiso de lectura a un log, listar las conexiones con `ss -tunapH` (ese comando exacto, que solo lee) y cambiar el modo del WAF (solo `shinji-soc-waf modo deteccion` y `shinji-soc-waf modo bloqueo`, letra por letra). Terminar un proceso y dar lectura pasan por scripts propios que validan lo que reciben: `kill_process.sh` solo termina el proceso si su línea de comando sigue siendo la del evento (para no matar un PID reutilizado) y `grant_log_access.sh` solo acepta rutas bajo `/var/log`, `/opt`, `/srv` y `/home`.

### Qué datos manda al panel

- **Métricas:** CPU, memoria, disco y red, cada 15 segundos.
- **Accesos web:** de cada línea de los logs de acceso de nginx/apache, la IP, el método, la ruta, el código de respuesta y el user-agent.
- **Inicios de sesión** de SSH y de la web de Proxmox: cuándo, servicio, resultado, usuario e IP. Nunca las líneas del log.
- **Eventos del sistema** del journal o de `auth.log`: fallos de `sudo` y `su`, cuentas nuevas, usuarios agregados a grupos y servicios de systemd que fallan. Solo el tipo, la cuenta, el objetivo (usuario, grupo o servicio) y un detalle corto ([cómo se usan](REFERENCIA.md#eventos-del-sistema-y-correlación-siem)).
- **Procesos** de cuentas de servicio que lanzan programas sospechosos: usuario, PID y línea de comando.
- **Inventario de paquetes** (`dpkg`), una vez al día.
- **Conexiones:** los puertos en escucha y las conexiones TCP salientes a IPs públicas (dirección, puerto, cuenta y proceso), cada minuto si hay cambios. Con cada una, quién lanzó el proceso: el servicio de systemd o la sesión, el usuario que había iniciado sesión, el paquete Debian y los procesos padre. No captura paquetes ni contenido ([cómo se usa](REFERENCIA.md#conexiones-del-host)).
- **Informe del sistema:** SO, hardware, servicios, puertos en escucha y logs encontrados, al arrancar y una vez al día.

Todo va al panel por la dirección que le diste al instalar, autenticado con la API key de ese servidor. El agente no manda nada a ningún otro lado.

## Ajustes después de instalar

### Qué logs lee

El agente busca los logs en `/var/log`, `/opt`, `/srv`, `/home` y `/root` (si tiene permiso), y lee solo los **logs de acceso web**: los que tienen líneas en formato *combined* de nginx/apache (lo revisa en las últimas líneas de cada archivo). Un log vacío se vigila si está en una carpeta de servidor web (`nginx`, `apache2`, `httpd`, `caddy`…) o tiene `access` en el nombre. Los demás (del sistema, de juegos, de aplicaciones) aparecen en la página del servidor como "Otros logs encontrados que no se leen": el detector web no los entiende. Los inicios de sesión SSH no salen de esos archivos sino del journal (ver [REFERENCIA.md](REFERENCIA.md#detección-de-intrusos)).

Nunca lee logs comprimidos (`.gz`, `.xz`…), rotados (`access.log.1`, `syslog-20261120`) ni binarios (`wtmp`, journal). Tolera las dos formas de rotar de logrotate (archivo nuevo o `copytruncate`). Cada día repite la búsqueda: un sitio nuevo se empieza a vigilar sin reiniciar el agente.

### Logs que el agente no puede leer

El agente busca solo los logs de cada servidor. Si alguno está en una carpeta cerrada, la página del servidor lo muestra en "Logs encontrados pero sin permiso", con un botón **Dar acceso** (rol admin, pide tu código MFA). Ese botón da al usuario `shinji-soc` permiso de **solo lectura** sobre esa ruta, sin cambiar dueños ni permisos existentes. Solo funciona bajo `/var/log`, `/opt`, `/srv` o `/home` (nunca `/root`).

### Fijar logs o cuentas a mano

Si el descubrimiento automático no encuentra un log, o quieres vigilar una cuenta de servicio concreta, edita `/opt/shinji-soc-agent/config.yaml` (los ejemplos están en `agent/config.example.yaml` del repositorio) y reinicia el servicio:

```bash
sudo systemctl restart shinji-soc-agent
```

Lo que fijes ahí gana sobre lo que el agente detecta solo.

### WAF opcional

El agente deja instalado el comando `shinji-soc-waf`, que pone un firewall de aplicaciones web (nginx + ModSecurity + OWASP CRS) delante de tus sitios. No se activa solo: ver [WAF.md](WAF.md).

## Actualización automática

El agente se actualiza solo y **sigue la versión del panel**: nunca queda más nuevo que el panel al que reporta.

Cada hora (con un retraso al azar de hasta 15 minutos, para que no se reinicien todos los servidores a la vez), el temporizador `shinji-soc-agent-update.timer`:

1. Le pregunta al panel qué versión del agente tiene (el hash de su `agent/install.sh`).
2. Si es la instalada, no hace nada.
3. Si es otra, baja `agent/install.sh` de GitHub (rama `main`) y lo instala **solo si coincide** con la del panel, con la misma dirección y API key. Si el panel todavía no se actualizó, o GitHub ya avanzó, espera a la próxima hora.

El panel nunca entrega código: solo dice qué versión. Así, quien tomara el control del panel no podría hacer que los agentes instalen otra cosa; como mucho, frenar sus actualizaciones. El código viene de GitHub, igual que el del panel.

En la página del servidor, en el informe, el dato **Agente** muestra la versión, si coincide con la del panel y la última revisión. Si una revisión falla, aparece un aviso; el detalle está en el servidor:

```bash
sudo shinji-soc-agent-update --estado
journalctl -u shinji-soc-agent-update -n 30
```

| Para | Comando |
|---|---|
| Revisar y actualizar ahora (sin esperar la hora) | `sudo shinji-soc-agent-update` |
| Ver la versión instalada y la última revisión | `sudo shinji-soc-agent-update --estado` |
| Desactivarla (reinstalar no la vuelve a activar) | `sudo shinji-soc-agent-update --desactivar` |
| Activarla de nuevo | `sudo shinji-soc-agent-update --activar` |
| Reintentar una versión que falló al instalarse | `sudo shinji-soc-agent-update --reintentar` |

Una versión que falla al instalarse queda anotada y no se reintenta sola; se prueba de nuevo con `--reintentar` o cuando haya otra. Para usar un fork propio, cambia `SHINJI_SOC_UPDATE_URL` en `/etc/default/shinji-soc-agent-update`.

Necesita que el panel tenga montada la carpeta `agent/` del repositorio (viene en el `docker-compose.yml` desde esta versión): con un panel anterior, el agente avisa "el panel no informa la versión del agente" y no se actualiza.

**Agentes instalados antes del 28 de noviembre de 2026** no tienen el actualizador: reinstálalos una vez (sección siguiente) y desde ahí se actualizan solos. Esa reinstalación también deja los archivos del agente como propiedad de root: antes eran del usuario `shinji-soc`, que podía modificar scripts que corren como root.

## Reinstalar, actualizar o cambiar la dirección del panel

El instalador se puede volver a correr sobre una instalación existente: reemplaza el código y la dirección del panel y la API key por las que le pases, y conserva tu `config.yaml`.

**Reinstalar o actualizar con la misma dirección y la misma API key.** Descarga el `install.sh` nuevo (paso 2) y corre:

```bash
sudo bash -c '. /opt/shinji-soc-agent/.env && bash /tmp/install.sh "$SHINJI_SOC_SERVER_URL" "$SHINJI_SOC_API_KEY" "${SHINJI_SOC_CA_FILE:-}"'
```

El tercer argumento conserva el certificado propio, si el agente tenía uno; si no tenía, va vacío y no cambia nada.

**Cambiar la dirección del panel** (por ejemplo, si lo mudaste a otro servidor o lo publicaste con Cloudflare Tunnel), conservando la API key:

```bash
sudo bash -c '. /opt/shinji-soc-agent/.env && bash /tmp/install.sh https://panel.tudominio.com "$SHINJI_SOC_API_KEY"'
```

Sin tercer argumento, el agente deja de usar el certificado propio que tuviera y confía en los certificados públicos, que es lo que necesita con Cloudflare Tunnel. Si el panel nuevo usa un certificado propio, agrega la ruta de su CA como tercer argumento.

Si instalaste el panel de cero (base de datos nueva), las API keys anteriores ya no existen: crea el servidor de nuevo en el panel e instala con la API key nueva.

## Pasar a HTTPS

Cuando el panel pasa de `http://` a `https://` con el certificado de la instalación ([manual de instalación](INSTALACION.md#instalaciones-anteriores-que-usaban-http)), los agentes que apuntaban a `http://IP:8000` siguen reportando por `http://` (el puerto atiende los dos) y, con la actualización automática, se pasan solos a `https://` en menos de una hora. Antes de cambiar la dirección comprueban la CA del panel con su API key y prueban la conexión; si algo falla, siguen por `http://` y lo anotan en `journalctl -u shinji-soc-agent-update`. Lo más común es que el nombre o la IP con que el agente llega al panel no esté en el certificado: agrégalo a `TLS_EXTRA_NAMES` en el panel ([manual de instalación](INSTALACION.md#7-certificado-https)).

Para pasarlo a mano (un agente sin actualización automática), en el servidor vigilado, como root, con el `install.sh` del paso 2:

```bash
curl -fsSk https://IP_DEL_PANEL:8000/ca.crt -o /tmp/shinji-soc-ca.crt
```

Compara la huella con la del panel (`sha256sum certs/ca.crt` en el servidor del panel, o **Configuración > Seguridad > HTTPS y certificado**):

```bash
sha256sum /tmp/shinji-soc-ca.crt
```

Si coinciden, reinstala conservando la API key:

```bash
sudo bash -c '. /opt/shinji-soc-agent/.env && bash /tmp/install.sh https://IP_DEL_PANEL:8000 "$SHINJI_SOC_API_KEY" /tmp/shinji-soc-ca.crt'
```

Los agentes que llegan por Cloudflare Tunnel (`https://panel.tudominio.com`) no cambian: siguen con el certificado público de Cloudflare. El agente del propio servidor del panel lo pasa a HTTPS el instalador del panel.

## Desinstalar

### 1. Quita el agente del servidor

En el servidor, como root. Primero en modo simulación, que muestra lo que haría sin cambiar nada:

```bash
sudo shinji-soc-uninstall --dry-run
```

```bash
sudo shinji-soc-uninstall
```

Pide escribir `QUITAR` para confirmar. Con `--yes` no pregunta:

```bash
sudo shinji-soc-uninstall --yes
```

Quita todo lo que puso el instalador:

- el servicio y la carpeta `/opt/shinji-soc-agent`, incluida la API key;
- el sudoers del agente;
- el jail de fail2ban. Las IPs bloqueadas desde el panel quedan desbloqueadas; los demás jails no se tocan;
- los permisos de lectura dados con **Dar acceso**. Los permisos de otros usuarios no se tocan;
- el usuario `shinji-soc`.

No quita los paquetes del sistema (`python3-venv`, `fail2ban`, `acl`, `sudo`), porque pueden estar en uso por otras cosas. Volver a correrlo no hace nada.

**Si el comando `shinji-soc-uninstall` no existe** (por ejemplo, porque se borró a mano), usa el script del repositorio:

```bash
curl -fsSL https://raw.githubusercontent.com/Andy1218100/Shinji-SOC/main/agent/uninstall.sh -o /tmp/uninstall.sh
```

```bash
sudo bash /tmp/uninstall.sh
```

**Agentes con el nombre anterior del proyecto** (Prox Secure, en `/opt/prox-secure-agent`): ese mismo `uninstall.sh` los reconoce y los quita igual. El instalador nuevo no instala mientras quede uno.

### 2. Borra el servidor del panel

El servidor y su historial (métricas, eventos, vulnerabilidades) siguen en el panel hasta que los borras: **Monitoreo >** el servidor **> Eliminar** (rol admin, pide tu código MFA). No se puede deshacer.

Si solo quieres dejar de vigilarlo por un tiempo, basta con desinstalar el agente: el historial se conserva y lo puedes volver a instalar más tarde con una API key nueva.

## Problemas frecuentes

**El instalador dice "Hay un agente instalado con el nombre anterior".** Queda un agente de Prox Secure. Quítalo con `uninstall.sh` (ver [Desinstalar](#desinstalar)) y vuelve a correr el instalador.

**El agente no se conecta: "certificate verify failed".** El agente tiene configurado un certificado propio (de una instalación anterior, por ejemplo con Caddy) y el panel ahora usa otro. Si el panel está detrás de Cloudflare Tunnel, reinstala con la dirección nueva y sin tercer argumento (ver [Cambiar la dirección del panel](#reinstalar-actualizar-o-cambiar-la-dirección-del-panel)).

**El agente recibe 403 desde Cloudflare.** Si la respuesta es una página de Cloudflare y no del panel, alguna regla de seguridad de Cloudflare (Access, WAF o protección contra bots) bloquea a clientes que no son navegadores. Exceptúa las rutas `/api/v1/` del dominio del panel.

**Para probar la conexión desde el servidor vigilado:**

```bash
curl -s -o /dev/null -w "%{http_code}\n" https://panel.tudominio.com/login
```

Tiene que mostrar `200`. Sin Cloudflare, prueba con `https://IP_DEL_SERVIDOR:8000/login` y agrega `--cacert /opt/shinji-soc-agent/ca.crt` al `curl` (con un panel por `http://`, la dirección `http://`).

**En `journalctl` aparecen errores 401.** La API key no existe en el panel: el servidor se borró del panel, o el panel se instaló de cero. Créalo de nuevo e instala con la API key nueva.

**"fail2ban no quedo activo".** Revisa la configuración de fail2ban con `fail2ban-client -t` y su log con `tail -n 30 /var/log/fail2ban.log`. Sin fail2ban, el agente funciona, pero los bloqueos de IP aprobados en el panel no se aplican.

**No aparecen eventos de ataques web.** El agente solo entiende los logs de acceso en formato *combined* de nginx/apache. Mira en la página del servidor qué logs vigila y si alguno figura sin permiso. Detrás de Cloudflare o de un túnel, el log tiene que llevar la IP real del visitante al final de cada línea (ver [REFERENCIA.md](REFERENCIA.md#proxies-cloudflare-y-la-ip-real)); si no, todos los pedidos parecen venir del túnel y no se cuentan por visitante.

**Agentes instalados antes del 26 de noviembre de 2026.** Mandaban la hora de los logs sin la zona horaria, y en un servidor que no está en UTC los ataques web quedaban fuera de la ventana de conteo. El panel ya lo compensa usando la hora de llegada, pero conviene reinstalar el agente (ver "Reinstalar, actualizar o cambiar la dirección del panel"): el nuevo además deja de leer logs que no son de acceso web.
