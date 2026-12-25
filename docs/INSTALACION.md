# Manual de instalación de Shinji SOC

Esta guía lleva de cero a una instalación funcionando: el servidor con el panel (con HTTPS desde el primer arranque y vigilándose a sí mismo), la cuenta de administración con MFA, los agentes en los servidores que quieres vigilar, la publicación opcional con Cloudflare Tunnel y la actualización automática.

- [1. Cómo está armado](#1-cómo-está-armado)
- [2. Requisitos](#2-requisitos)
- [3. Instalar el servidor](#3-instalar-el-servidor)
- [4. Primer ingreso: la cuenta super admin](#4-primer-ingreso-la-cuenta-super-admin)
- [5. Publicar el panel con Cloudflare Tunnel](#5-publicar-el-panel-con-cloudflare-tunnel)
- [6. Agregar servidores (agentes)](#6-agregar-servidores-agentes)
- [7. Certificado HTTPS](#7-certificado-https)
- [8. Actualización automática](#8-actualización-automática)
- [9. Configuración opcional](#9-configuración-opcional)
- [10. Respaldos](#10-respaldos)
- [11. Quitar un servidor o desinstalar todo](#11-quitar-un-servidor-o-desinstalar-todo)
- [12. Solución de problemas](#12-solución-de-problemas)
- [13. Actualizar desde versiones anteriores](#13-actualizar-desde-versiones-anteriores)

---

## 1. Cómo está armado

```
 Servidores vigilados          Cloudflare                Servidor de Shinji SOC (Docker)
 ┌──────────────────┐  HTTPS   ┌────────────────┐ túnel  ┌───────────────────────────────────┐
 │ agente           │ ───────► │ panel.         │ ◄───── │ cloudflared  túnel saliente       │
 │ (systemd, Python)│          │ tudominio.com  │        │ server       panel + API          │
 └──────────────────┘          └────────────────┘        │ db           PostgreSQL+TimescaleDB│
 ┌──────────────────┐                ▲                   │ ollama       IA local             │
 │ agente           │ ───────────────┘                   │ backup       respaldos            │
 └──────────────────┘                                    └───────────────────────────────────┘
        Tu navegador ──── https://panel.tudominio.com ────┘
```

- **El servidor** corre en Docker: el panel web, la base de datos, la IA local y los respaldos.
- **Cloudflare Tunnel** publica el panel en tu dominio con HTTPS y un certificado público. El contenedor `cloudflared` abre una conexión **saliente** hacia Cloudflare: no hace falta abrir puertos en el router ni en el firewall.
- **El agente** se instala en cada servidor Linux que quieres vigilar. Manda métricas, logs de acceso, inicios de sesión SSH y el inventario de paquetes a `https://panel.tudominio.com`, y ejecuta los bloqueos que apruebas en el panel.

Cloudflare es opcional: el panel también funciona solo en tu red, por `https://IP:8000`. El instalador crea un certificado firmado por una autoridad (CA) propia de la instalación, así que el tráfico va cifrado desde el primer arranque, también en la red local ([sección 7](#7-certificado-https)). El servidor del panel queda vigilado por su propio agente desde la instalación.

## 2. Requisitos

### Servidor de Shinji SOC

| | Mínimo | Comentario |
|---|---|---|
| Sistema | Linux con Docker Engine, Docker Compose v2 y git | Para Proxmox VE: en una VM, no en el host (ver abajo). También funciona con Docker Desktop en Windows o macOS, pero la actualización automática necesita Linux. |
| Memoria | 6 GB libres para Docker | Medido: Ollama ocupa 3,4 GiB con el modelo `qwen2.5:3b` cargado; el resto de los contenedores, unos 250 MiB. |
| Disco | 20 GB | Medido: imágenes 11,5 GB (Ollama 8,5 GB), modelo 1,9 GB, base GeoIP 50 MB, más la base de datos y los respaldos. |
| CPU | 4 núcleos | La IA corre en CPU; no hace falta GPU. |

**Con Proxmox VE**, instala Shinji SOC dentro de una VM: la documentación de Proxmox indica que correr contenedores dentro de una VM "remains a recommended practice" ([Proxmox VE: Linux Container](https://pve.proxmox.com/wiki/Linux_Container)).

### Preparar el servidor del panel

> **El instalador de la [sección 3](#3-instalar-el-servidor) hace todo esto solo.** Estos son los mismos pasos a mano, por si prefieres hacerlos tú o el instalador se detiene en alguno.

Para Ubuntu 22.04, 24.04, 26.04 y 26.10, y Debian 12 y 13: los sistemas que soporta Docker Engine ([Ubuntu](https://docs.docker.com/engine/install/ubuntu/), [Debian](https://docs.docker.com/engine/install/debian/)). Los comandos siguen esas dos guías oficiales y se corren **como root**, en orden.

El panel necesita **Docker Engine** de Docker con el plugin **Docker Compose v2**. No sirven Podman, aunque traiga el comando `docker`, ni el `docker-compose` (v1) de la distribución.

> **Por qué importa:** en un Ubuntu 24.04 con Podman instalado pasó lo siguiente:
> - El comando `docker` lo atendía Podman ("Emulate Docker CLI using podman").
> - `docker compose` usaba el Docker Compose v1, que en Python 3.12 no arranca (`No module named 'distutils'`).
> - Con Docker Engine ya instalado, el socket `/run/docker.sock` seguía siendo de Podman (`docker info` mostraba la versión 4.9.3 de Podman).
> - Los contenedores no resolvían nombres de internet, así que la descarga del modelo fallaba.
>
> Los pasos 2 y 3 evitan todo eso.

**1. Paquetes básicos**

```bash
apt update && apt install -y git ca-certificates curl
```

**2. Quita los paquetes que chocan con Docker Engine.** Es la lista de las guías de Docker. Si no hay ninguno instalado, `apt` lo dice y no pasa nada:

```bash
apt remove $(dpkg --get-selections docker.io docker-compose docker-compose-v2 docker-doc docker-buildx podman-docker containerd runc | cut -f1)
```

`podman-docker` es el paquete que convierte `docker` en Podman: instala un `/usr/bin/docker` que llama a Podman y un enlace `/run/docker.sock` → `/run/podman/podman.sock`.

**3. Si el equipo tiene Podman.** Si no lo usas para nada más, quítalo:

```bash
apt remove podman
```

Si lo usas para otra cosa, deja Podman pero apaga su servicio:

```bash
systemctl disable --now podman.socket podman.service
```

En ambos casos, borra el enlace que Podman deja en el lugar del socket de Docker y los contenedores de un intento anterior del panel. Los comandos no hacen nada si no hay enlace o contenedores:

```bash
[ -L /run/docker.sock ] && rm -f /run/docker.sock; command -v podman >/dev/null && podman ps -a
```

```bash
podman rm -af
```

El segundo solo si los contenedores que mostró `podman ps -a` son del panel (`shinji-soc-...`).

**4. Agrega el repositorio de Docker.** Los mismos comandos sirven en Ubuntu y en Debian: `$ID` dice cuál es.

```bash
install -m 0755 -d /etc/apt/keyrings && . /etc/os-release && curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc && chmod a+r /etc/apt/keyrings/docker.asc
```

```bash
. /etc/os-release && tee /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/$ID
Suites: ${UBUNTU_CODENAME:-$VERSION_CODENAME}
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
```

**5. Instala Docker Engine y Docker Compose v2**

```bash
apt update && apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

```bash
systemctl enable --now docker
```

**6. Comprueba.** Esto tiene que mostrar la versión de Docker Engine (29.x o similar; un 4.x o 5.x es Podman) y `v2` o superior para Compose:

```bash
docker info --format '{{.ServerVersion}}' && docker compose version
```

Después de clonar el repositorio (paso 1 de la [sección 3](#3-instalar-el-servidor)), `scripts/check_requirements.sh` revisa todo esto y más: Podman, puertos ocupados, memoria, disco y DNS.

### Para publicar con Cloudflare Tunnel

- Una cuenta de Cloudflare (gratuita).
- Un dominio agregado a Cloudflare.

### Servidores que vas a vigilar

- Debian, Ubuntu o derivados, con `systemd`. Probado en Proxmox VE 8 (Debian 13).
- Acceso como `root`.
- Salida a internet hacia tu dominio (o acceso por la red al puerto 8000, si no usas Cloudflare).

Detalle en la [guía del agente](AGENTE.md#requisitos).

## 3. Instalar el servidor

El panel se instala en `/opt/shinji-soc`. Los comandos de esta guía se corren **como root** (o con `sudo`) **dentro de esa carpeta**: la carpeta es de root, y el `.env` y los respaldos tienen contraseñas y claves.

**1. Descarga el código.** Hazlo con `git clone` (no descargando un zip): la actualización automática usa git.

```bash
sudo apt update && sudo apt install -y git
```

```bash
sudo git clone https://github.com/Andy1218100/Shinji-SOC.git /opt/shinji-soc
```

```bash
cd /opt/shinji-soc
```

> **¿Ya tienes el panel instalado en otra carpeta?** Muévelo con `scripts/move_to_opt.sh` (ver [Mover el panel a /opt/shinji-soc](#mover-el-panel-a-optshinji-soc)); no lo clones de nuevo.

**2. Corre el instalador**

```bash
sudo bash scripts/install.sh
```

Hace, en orden:

1. **Instala lo que falta:** git, curl, Docker Engine y Docker Compose v2, desde el repositorio oficial de Docker, como en [Preparar el servidor del panel](#preparar-el-servidor-del-panel). Si ya están, los salta.
2. **Quita lo que choca con Docker Engine:** `podman-docker`, `docker.io`, el Compose v1 y el resto de la lista de las guías de Docker. Antes muestra todo lo que `apt` va a quitar (también lo que depende de esos paquetes, como Podman) y pregunta. Si Podman queda instalado, apaga su servicio y borra el enlace que deja en el lugar del socket de Docker. Si hay contenedores de Podman de un intento anterior del panel (`shinji-soc-...`), pregunta si borrarlos; los demás no los toca.
3. **Comprueba el resultado** con `scripts/check_requirements.sh`. Si queda algo que no puede resolver solo, como un puerto ocupado por otro programa, se detiene y dice cómo resolverlo.
4. **Crea el `.env`** y pregunta lo único que hay que decidir antes de arrancar: **la contraseña de la base de datos**. Pide escribirla dos veces y no la muestra. Al menos 12 caracteres, sin `$`, comillas, `\`, `` ` ``, `#` ni espacios, porque Docker Compose los interpreta. Si aprietas Enter sin escribir nada, genera una al azar; queda en el `.env` y no hace falta recordarla. La clave de las sesiones (`SESSION_SECRET_KEY`) la genera sola. Lo demás queda como en `.env.example` y se cambia después desde el panel, en **Configuración**.
5. **Crea el certificado HTTPS** con `scripts/tls_cert.sh`: una CA propia de la instalación y un certificado del panel firmado por ella, válido para `localhost`, el nombre del equipo y sus IPs. No hay que configurar nada; cómo cambiarlo después está en la [sección 7](#7-certificado-https).
6. **Levanta los contenedores** y espera a que el panel responda. La primera vez descarga unos 11 GB de imágenes y tarda varios minutos.
7. **Descarga el modelo de IA** (`qwen2.5:3b`, 1,9 GB). Si falla, el panel funciona igual; se reintenta con `docker compose exec ollama ollama pull qwen2.5:3b`.
8. **Instala el agente en el mismo servidor**, para que el panel vigile la máquina en la que corre desde el primer momento: aparece en **Monitoreo** con el nombre del equipo. Si la instalación del agente falla, el panel funciona igual; el detalle queda en `/var/log/shinji-soc-agent-install.log`.
9. **Pregunta si activar la [actualización automática](#8-actualización-automática).**
10. **Muestra la dirección del panel** (`https://IP:8000`), **la huella del certificado** para comprobarlo en el navegador y **el código de instalación** para crear la cuenta super admin ([sección 4](#4-primer-ingreso-la-cuenta-super-admin)).

Se puede volver a correr: lo que ya está hecho lo salta, y un `.env` que ya existe no lo cambia. Nunca borra datos sin preguntar. Si encuentra una base de datos de un intento anterior y el `.env` no tiene su contraseña, pregunta si borrarla; si no, se detiene, porque una contraseña nueva no entraría en esa base.

| Opción | Para |
|---|---|
| `--yes` | No preguntar nada: contraseña de la base al azar y actualización automática activada. Si hiciera falta borrar algo, se detiene. |
| `--no-model` | No descargar el modelo de IA (por ejemplo, si vas a usar Claude). |
| `--no-agent` | No instalar el agente en el servidor del panel. |

> **Elige la contraseña de la base al instalar.** Postgres la lee una sola vez, cuando crea la base; cambiarla después en el `.env` no la cambia en la base (ver [Cambié la contraseña de la base de datos](#cambié-la-contraseña-de-la-base-de-datos-en-el-env)).

> **Importante:** el `.env` contiene contraseñas y claves. No lo subas a ningún repositorio (ya está en `.gitignore`). El instalador lo deja legible solo para root.

> **Por qué este modelo:** en una PC sin GPU, `llama3.1:8b` tardó unos 9 minutos en una sola respuesta, y `qwen2.5:3b` responde en segundos. Si tu servidor tiene GPU, puedes elegir un modelo más grande en Configuración > Inteligencia artificial.

### Instalar a mano, sin el instalador

Los mismos pasos que hace `scripts/install.sh`, uno por uno. Antes, prepara el servidor con [Preparar el servidor del panel](#preparar-el-servidor-del-panel).

**1. Comprueba los requisitos.** Solo revisa, no cambia nada:

```bash
bash scripts/check_requirements.sh
```

Tiene que terminar con "Listo: no falta nada obligatorio". Cada `[FALTA]` trae debajo el comando que la resuelve (los pasos completos están en [Preparar el servidor del panel](#preparar-el-servidor-del-panel)); los `[AVISO]` no impiden instalar. Revisa:

- que `docker` sea Docker Engine y no Podman;
- que `docker compose` sea la v2;
- que los puertos 5432, 11434 y 8000 estén libres;
- la memoria, el disco y los núcleos;
- que se resuelvan GitHub, Docker Hub y el registro de modelos de Ollama.

**2. Crea el archivo de configuración**

```bash
cp .env.example .env
```

Edita `.env` y cambia como mínimo:

- `POSTGRES_PASSWORD`: una contraseña larga para la base de datos.
- `SESSION_SECRET_KEY`: la clave que firma las sesiones.

Para generar valores al azar:

```bash
openssl rand -hex 32
```

> **Elige la contraseña de la base antes del primer arranque.** Postgres la lee una sola vez, cuando crea la base; cambiarla después en el `.env` no la cambia en la base (ver [Cambié la contraseña de la base de datos](#cambié-la-contraseña-de-la-base-de-datos-en-el-env)). No uses `$` en ella: Docker Compose lo interpreta como una variable.

Todo lo demás se puede dejar como está y ajustar después desde el panel, en **Configuración**.

> **Importante:** el `.env` contiene contraseñas y claves. No lo subas a ningún repositorio (ya está en `.gitignore`).

**3. Crea el certificado HTTPS.** Con `SERVER_TLS=true` (lo trae `.env.example`) el panel no arranca sin él:

```bash
sudo bash scripts/tls_cert.sh
```

Si prefieres HTTP sin cifrar (por ejemplo, porque solo vas a entrar por Cloudflare Tunnel), pon `SERVER_TLS=false` en el `.env` y salta este paso.

**4. Levanta los contenedores**

```bash
docker compose up -d --build
```

La primera vez tarda varios minutos: descarga unos 11 GB de imágenes.

**5. Descarga el modelo de IA**

```bash
docker compose exec ollama ollama pull qwen2.5:3b
```

Son 1,9 GB. Sin el modelo, el panel funciona igual, pero los eventos y las vulnerabilidades no tienen explicación de la IA.

**6. Comprueba que todo esté corriendo**

```bash
docker compose ps
```

`db`, `ollama`, `server` y `backup` tienen que aparecer como `Up`, y `db` como `healthy`.

**7. Vigila el propio servidor (opcional).** Crea el host y su API key, e instala el agente apuntando al panel local:

```bash
KEY=$(docker compose exec -T server python -m app.cli local-host "$(hostname)")
```

```bash
sudo bash agent/install.sh https://127.0.0.1:8000 "$KEY" certs/ca.crt
```

Con `SERVER_TLS=false`, usa `http://127.0.0.1:8000` y sin el tercer argumento.

## 4. Primer ingreso: la cuenta super admin

**1. Busca el código de instalación.** El instalador lo muestra al terminar. Si no lo tienes a mano, el servidor lo escribe en su log al arrancar, mientras no exista ninguna cuenta:

```bash
docker compose logs server | grep "Codigo de instalacion"
```

Este código existe para que nadie más pueda crear la cuenta de administración si el panel queda expuesto antes de que lo hagas tú. Después de 10 intentos fallidos se genera uno nuevo.

**2. Abre el panel.** Sin usuarios, te lleva solo al asistente de primera instalación.

- Desde el mismo servidor, o desde tu red: `https://IP_DEL_SERVIDOR:8000`. El navegador avisa que el certificado no es de confianza, porque lo firmó la CA de tu instalación y no una pública: comprueba que la huella SHA-256 que muestra el navegador sea la que mostró el instalador, y continúa. Para que no vuelva a avisar, importa la CA ([sección 7](#7-certificado-https)).
- Si el servidor es remoto y solo tienes SSH, abre un túnel desde tu equipo y entra a `https://localhost:8000`:

  ```bash
  ssh -N -L 8000:127.0.0.1:8000 usuario@servidor
  ```

- O publica primero el panel con Cloudflare Tunnel (sección 5) y entra por tu dominio.

![Asistente de primera instalación](img/instalacion-setup.png)

**3. Crea la cuenta:** el código, un nombre de usuario y una contraseña de al menos 10 caracteres.

**4. Activa el MFA:** escanea el código QR con tu app de autenticación (Google Authenticator, Microsoft Authenticator, Authy, 2FAS, Aegis…) y escribe el código de 6 dígitos que muestra. La cuenta se crea recién en ese momento.

**5. Guarda los códigos de respaldo** que aparecen al final. La cuenta super admin no se puede resetear desde el panel: si pierdes el teléfono, esos códigos son la única forma de volver a entrar.

El paso a paso con capturas está en el [manual de MFA](MFA.md).

**Sin navegador a mano**, la cuenta también se puede crear por terminal. Da una contraseña temporal; el primer ingreso pide cambiarla y activar el MFA:

```bash
docker compose exec server python create_first_admin.py tu_usuario
```

### Roles

| Rol | Qué puede hacer |
|---|---|
| `superadmin` | Todo. Es el único que entra a Configuración y el único que crea cuentas admin. Hay uno solo y no se puede desactivar desde el panel. |
| `admin` | Ve todo, aprueba bloqueos, agrega y elimina servidores, y gestiona las cuentas de solo lectura. |
| `viewer` | Solo lectura. |

Las demás cuentas se crean en **Usuarios**: el sistema genera una contraseña temporal que se muestra una sola vez, y esa persona activa su propio MFA en su primer ingreso.

## 5. Publicar el panel con Cloudflare Tunnel

El proyecto trae el contenedor `cloudflared` listo; solo le falta el token de tu túnel.

**1. Crea el túnel en Cloudflare.** En el panel de Cloudflare: **Networking > Tunnels > Create a tunnel**, ponle un nombre (por ejemplo `shinji-soc`) y elige **Create Tunnel**. Cloudflare muestra un comando de instalación: no hace falta correrlo. Copia de ese comando solo el **token**, la cadena larga que empieza con `eyJ`.

**2. Activa el túnel en el `.env`:**

```
COMPOSE_PROFILES=cloudflare
CLOUDFLARE_TUNNEL_TOKEN=eyJ...el token completo...
```

```bash
docker compose up -d
```

En el panel de Cloudflare, el túnel tiene que pasar a estado conectado; elige **Continue**.

**3. Publica el panel.** En el túnel, pestaña **Routes > Add route > Published application**:

- **Subdomain:** por ejemplo `panel`.
- **Domain:** tu dominio.
- **Service URL:** `https://server:8000` (con `SERVER_TLS=false`, `http://server:8000`).

  Es `server`, el nombre del contenedor del panel, y no `localhost`: `cloudflared` corre en su propio contenedor y llega al panel por la red interna de Docker.

- Con `https://`, en **Additional application settings > TLS**, activa **No TLS Verify**. El certificado del panel lo firmó la CA de tu instalación, que Cloudflare no conoce; sin esa opción, el dominio responde con un error 502. Los visitantes ven el certificado público de Cloudflare.

Elige **Add route**. El panel queda en `https://panel.tudominio.com`, con un certificado público ([documentación de Cloudflare](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/get-started/create-remote-tunnel/)).

> **Si agregas Cloudflare Access** (una pantalla de inicio de sesión de Cloudflare delante del panel), los agentes y el servidor MCP no pueden pasar por ella: deja fuera de Access las rutas `/api/v1/` que usan, o no lo actives. El panel ya pide usuario, contraseña y MFA.

## 6. Agregar servidores (agentes)

La [guía del agente](AGENTE.md) tiene todo el detalle. En resumen:

**1. Crea el servidor en el panel:** **Monitoreo > + Nuevo host**. El panel muestra una sola vez el comando de instalación con la API key.

**2. En el servidor que vas a vigilar**, como root, descarga el instalador y córrelo con la dirección pública del panel:

```bash
curl -fsSL https://raw.githubusercontent.com/Andy1218100/Shinji-SOC/main/agent/install.sh -o /tmp/install.sh
```

```bash
sudo bash /tmp/install.sh https://panel.tudominio.com LA_API_KEY
```

Con Cloudflare Tunnel no hace falta ningún certificado extra. Sin Cloudflare, el comando que muestra el panel ya incluye la descarga de la CA y la comprobación de su huella ([guía del agente](AGENTE.md#2-instalar)).

**3. Comprueba:** `systemctl status shinji-soc-agent`. En el panel, el servidor aparece en **Monitoreo** con métricas en menos de un minuto.

## 7. Certificado HTTPS

El instalador deja el panel en `https://IP:8000` sin pedir nada. `scripts/tls_cert.sh` crea:

| Archivo | Qué es |
|---|---|
| `certs/ca.key`, `certs/ca.crt` | La autoridad (CA) propia de esta instalación, de 10 años. La clave queda solo en el servidor, legible solo para root, y no entra al contenedor. |
| `certs/server/tls.crt`, `certs/server/tls.key` | El certificado del panel, firmado por esa CA, de 825 días. Vale para `localhost`, `127.0.0.1`, el nombre del equipo y sus IPs. |

La actualización automática ([sección 8](#8-actualización-automática)) lo renueva sola cuando faltan menos de 30 días o el servidor tiene una IP o un nombre nuevo, y reinicia el panel. Los agentes no se tocan: confían en la CA, que no cambia.

Su estado, su huella y estos mismos pasos se ven en el panel, en **Configuración > Seguridad > HTTPS y certificado**.

**Que el navegador no avise.** Descarga la CA desde `https://IP_DEL_SERVIDOR:8000/ca.crt` (o desde Configuración) e impórtala como autoridad de confianza en el equipo desde el que entras:

- Windows: doble clic en el archivo, **Instalar certificado**, **Equipo local**, **Colocar todos los certificados en el siguiente almacén**, **Entidades de certificación raíz de confianza**.
- macOS: ábrelo en **Acceso a Llaveros**, y en el certificado, **Confiar > Al utilizar este certificado: Confiar siempre**.
- Linux (Debian/Ubuntu): `sudo cp shinji-soc-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`. Firefox usa su propio almacén: **Ajustes > Privacidad y seguridad > Certificados > Ver certificados > Autoridades > Importar**.

Importa solo una CA cuya huella hayas comprobado: el instalador la muestra al terminar, y también `sha256sum certs/ca.crt` en el servidor.

**Agregar un nombre o una IP** (un dominio interno, otra red): ponlos en `TLS_EXTRA_NAMES` del `.env`, separados por coma (por ejemplo `TLS_EXTRA_NAMES=soc.empresa.local,10.8.0.1`), y renueva:

```bash
sudo bash scripts/tls_cert.sh --renew && sudo docker compose restart server
```

**Usar tu propio certificado** (de Let's Encrypt o de la CA de tu empresa): copia el certificado con su cadena y la clave, y reinicia. La renovación automática no toca un certificado que no firmó la CA de la instalación:

```bash
sudo cp fullchain.pem certs/server/tls.crt
```

```bash
sudo install -m 600 privkey.pem certs/server/tls.key
```

```bash
sudo docker compose restart server
```

Si los agentes se instalaron con `certs/ca.crt`, con un certificado público ya no lo necesitan, pero tampoco molesta: si el certificado nuevo no lo firmó esa CA, reinstálalos sin el tercer argumento ([guía del agente](AGENTE.md#pasar-a-https)). Para volver al certificado de la instalación, usa el `--renew` de arriba.

**Ver el estado desde la terminal:**

```bash
sudo bash scripts/tls_cert.sh --check
```

**HTTP en el mismo puerto.** Con HTTPS activo, el puerto 8000 también atiende HTTP, pero solo para lo que no es un navegador: los agentes (traen su API key), el servidor MCP (trae su token) y `/ca.crt`. A un navegador que entra por `http://` se lo manda a `https://`. Por eso los agentes instalados con `http://` no dejan de reportar al activar HTTPS. Las peticiones que llegan por HTTPS a través de un proxy (Cloudflare Tunnel con `http://server:8000`) tampoco se redirigen.

**Volver a HTTP** (no recomendado; por ejemplo, si solo entras por Cloudflare Tunnel): `SERVER_TLS=false` en el `.env`, `sudo docker compose up -d server`, y en Cloudflare la Service URL vuelve a `http://server:8000`. Los agentes que apuntaban a `https://` hay que reinstalarlos con `http://`.

**Cerrar el puerto 8000 a la red.** Si todo entra por Cloudflare, pon `SERVER_BIND=127.0.0.1` en el `.env` y aplica con `sudo docker compose up -d server`. El panel queda solo para el propio servidor (su agente sigue llegando por `127.0.0.1`); `cloudflared` llega por la red interna de Docker. En Docker Desktop, la primera vez puede fallar con "ports are not available", porque el puerto del contenedor anterior todavía no se liberó; volver a correrlo lo resuelve.

### Instalaciones anteriores, que usaban HTTP

Una instalación anterior sigue por HTTP al actualizarse: su `.env` no tiene `SERVER_TLS`. Para pasar a HTTPS, en el panel: **Configuración > Seguridad > HTTPS y certificado > Activar HTTPS**, con el código MFA. El servidor:

1. crea la CA y el certificado (`scripts/tls_cert.sh`);
2. pone `SERVER_TLS=true` en el `.env` y reinicia el contenedor del panel, que vuelve en unos segundos por `https://`. Si no responde por HTTPS en 2 minutos, vuelve a HTTP como estaba y la página muestra el error;
3. pasa a `https://` el agente del propio servidor.

La página pasa sola a `https://`. El navegador avisa que no conoce el certificado hasta que importes la CA (arriba).

Los agentes de los demás servidores siguen reportando por `http://` y se pasan solos a `https://` con su actualización automática, en menos de una hora: bajan `/ca.crt`, comprueban que su huella sea la que el panel les informó con su API key, prueban `https://` con ella y recién entonces cambian la dirección. Si el nombre o la IP con que el agente llega al panel no está en el certificado, sigue por `http://`: agrégalo a `TLS_EXTRA_NAMES` (arriba). Los que no tienen actualización automática se pasan a mano ([guía del agente](AGENTE.md#pasar-a-https)). Con Cloudflare no hace falta cambiar nada; si quieres que el tramo hasta el panel también vaya cifrado, cambia la Service URL a `https://server:8000` con **No TLS Verify**.

El botón lo atiende `scripts/panel_requests.sh` en el servidor, a través de la unidad `shinji-soc-requests.path` de systemd: el contenedor del panel no tiene acceso al servidor y solo deja un archivo en `server/data/requests/`. La instalan el instalador y la actualización automática. Si no está, la página muestra el comando para instalarla:

```bash
cd /opt/shinji-soc && sudo bash scripts/panel_requests.sh --install
```

Sin el panel, desde el servidor, también se puede volver a correr el instalador, que pregunta si activar HTTPS:

```bash
cd /opt/shinji-soc && sudo bash scripts/install.sh
```

## 8. Actualización automática

`scripts/update.sh` actualiza Shinji SOC a la última versión publicada en GitHub. Para que lo haga solo, cada hora:

```bash
sudo bash scripts/install_auto_update.sh
```

Instala un temporizador de systemd (`shinji-soc-update.timer`). En cada corrida:

1. Consulta GitHub. Si no hay nada nuevo, termina.
2. Si solo cambió documentación, actualiza los archivos y no reinicia nada.
3. Si cambió código:
   - respalda la base en `backups/shinjisoc-AAAAMMDD-HHMMSS-antes-de-actualizar.dump` (conserva los últimos 5);
   - actualiza, reconstruye los contenedores y comprueba que el panel responda;
   - si no responde en 3 minutos, vuelve a la versión anterior y no reintenta esa versión hasta que salga otra.
4. Si cambió el agente, lo avisa en el registro. Los agentes con actualización automática se ponen en la versión del panel solos, en la hora siguiente; los instalados antes del 28 de noviembre de 2026 se reinstalan una vez a mano ([guía del agente](AGENTE.md#actualización-automática)).

No toca nada si encuentra archivos del proyecto modificados a mano: el `.env` y `docker-compose.override.yml` no cuentan, porque no son parte del repositorio.

**Comandos útiles:**

| Para | Comando |
|---|---|
| Ver qué hizo | `journalctl -u shinji-soc-update` |
| Ver cuándo corre | `systemctl list-timers shinji-soc-update.timer` |
| Actualizar ahora | `sudo systemctl start shinji-soc-update.service` |
| Ver si hay una versión nueva, sin instalarla | `sudo bash scripts/update.sh --check` |
| Reintentar una versión que falló | `sudo bash scripts/update.sh --retry` |
| Quitar la actualización automática | `sudo bash scripts/install_auto_update.sh --remove` |

Sin el temporizador, `sudo bash scripts/update.sh` hace lo mismo a mano.

> La actualización automática instala lo que se publique en la rama `main` del repositorio, sin revisión de por medio. Si prefieres revisar cada cambio antes, no instales el temporizador y usa `update.sh --check` y `update.sh` a mano.

## 9. Configuración opcional

Todo esto se hace desde **Configuración** (solo super admin); guardar pide tu código MFA. Los detalles de cada función están en la [referencia técnica](REFERENCIA.md).

- **Mapa de ataques (GeoIP):** crea una cuenta gratuita en [MaxMind](https://www.maxmind.com/en/geolite2/signup), genera una License Key, guarda el Account ID y la License Key, y usa el botón **Descargar base GeoIP**. Sin esto, los ataques aparecen en la lista pero no en el mapa.
- **Notificaciones:** Telegram, ntfy o correo (SMTP), con un botón de prueba. Por defecto solo avisan lo crítico y no incluyen la IP de origen.
- **IA con Claude:** cambia el motor a Claude y pega una API key de Anthropic. Por defecto todo pasa por la IA local y no sale ningún dato del servidor.
- **Auditoría de la IA local con Claude:** genera el token de auditoría y registra `tools/mcp_audit/server.py` en Claude Code o Claude Desktop (ver la [guía del servidor MCP](MCP.md)).
- **Limitar la CPU de la IA:** en un equipo con pocos núcleos, Ollama puede dejarlos todos al 100 % durante un escaneo. Crea un `docker-compose.override.yml` (no se versiona; Compose lo carga solo) y corre `docker compose up -d ollama`:

  ```yaml
  services:
    ollama:
      cpus: "4"
  ```

## 10. Respaldos

El contenedor `backup` respalda la base cada 24 horas en la carpeta `backups/` y conserva los últimos 14. En **Configuración > Respaldos** se ve su estado, se ajustan el intervalo y la cantidad, y está el botón **Respaldar ahora**.

> **Los respaldos contienen los hashes de las contraseñas, los secretos del MFA y las API keys de los agentes.** Cópialos fuera de este servidor, a un lugar seguro. Un respaldo en el mismo disco no sirve si se pierde el disco.

Para restaurar uno (pide confirmación y guarda antes una copia del estado actual):

```bash
sudo bash scripts/restore_backup.sh backups/shinjisoc-AAAAMMDD-HHMMSS.dump
```

## 11. Quitar un servidor o desinstalar todo

**Quitar el agente de un servidor** (detalle en la [guía del agente](AGENTE.md#desinstalar)). En ese servidor, como root:

```bash
shinji-soc-uninstall --dry-run
```

```bash
shinji-soc-uninstall
```

Después borra el servidor del panel: **Monitoreo >** el servidor **> Eliminar** (pide MFA).

**Desinstalar el servidor de Shinji SOC:**

```bash
sudo bash scripts/install_auto_update.sh --remove
```

```bash
docker compose down
```

Eso detiene y quita los contenedores, pero conserva los datos. Para borrar también la base de datos y el modelo de IA (no se puede deshacer):

```bash
docker compose down -v
```

La carpeta `/opt/shinji-soc` queda con el `.env` y los respaldos (`backups/`). Copia antes los respaldos que quieras guardar; después se borra con `sudo rm -rf /opt/shinji-soc`.

En Cloudflare, borra el túnel desde **Networking > Tunnels**.

## 12. Solución de problemas

Ante un problema al instalar o levantar los contenedores, corre primero `bash scripts/check_requirements.sh`: revisa lo de esta primera parte y dice cómo resolverlo.

### Docker, Podman y puertos

**`docker compose` dice "Emulate Docker CLI using podman" o falla con `No module named 'distutils'`.** El comando `docker` es Podman (paquete `podman-docker`), y `docker compose` usa el Docker Compose v1, escrito en Python, que no arranca en Python 3.12. Instala Docker Engine con los pasos de [Preparar el servidor del panel](#preparar-el-servidor-del-panel).

**`docker info --format '{{.ServerVersion}}'` muestra 4.x o 5.x, o `docker ps` y `podman ps` muestran los mismos contenedores.** Docker Engine está instalado, pero `/run/docker.sock` todavía lo atiende Podman: es el enlace que deja `podman-docker`. Borra los contenedores de Podman, apaga su servicio y devuélvele el socket a Docker:

```bash
podman rm -af; systemctl disable --now podman.socket podman.service; [ -L /run/docker.sock ] && rm -f /run/docker.sock; systemctl restart docker.socket docker
```

Comprueba con `docker info --format '{{.ServerVersion}}'` (tiene que dar la versión de Docker Engine) y levanta de nuevo con `docker compose up -d --build`. Docker no ve los volúmenes de Podman: la base empieza vacía y la cuenta super admin se crea otra vez ([sección 4](#4-primer-ingreso-la-cuenta-super-admin)).

**La descarga del modelo falla con `lookup registry.ollama.ai on 10.89.0.1:53 ... connection refused`.** Los contenedores corren en Podman: `10.89.0.0/16` es el rango donde Podman crea sus redes ([containers.conf](https://github.com/containers/common/blob/main/docs/containers.conf.5.md), `default_subnet_pools`). En Docker, los contenedores de Compose usan el DNS interno `127.0.0.11` ([Docker: DNS services](https://docs.docker.com/engine/network/)). Es el mismo caso del punto anterior.

**`failed to bind host port 127.0.0.1:5432/tcp: address already in use`** (o 11434, o 8000). Otro programa usa ese puerto. Mira cuál:

```bash
ss -ltnp | grep -E ':(5432|11434|8000)\b'
```

- `conmon`, `podman` o `rootlessport`: contenedores de Podman de un intento anterior; quítalos con `podman rm -af`.
- `postgres`: un PostgreSQL instalado en el equipo. Si no lo usas, `systemctl disable --now postgresql`. Si lo usas, cambia el puerto del panel en un `docker-compose.override.yml`; no se versiona y la actualización automática no lo toca. El panel llega a la base por la red interna de Docker, así que el puerto del equipo solo sirve para entrar a mano. `!override` reemplaza la lista de puertos en vez de sumarle uno:

  ```yaml
  services:
    db:
      ports: !override
        - "127.0.0.1:5433:5432"
  ```

- Otro programa en el 8000: cambia el puerto del panel de la misma forma, en `server`, con `- "${SERVER_BIND:-0.0.0.0}:8080:8000"`, y usa ese puerto en las direcciones `http://IP:8080`. `cloudflared` no cambia: llega al panel por la red interna (`http://server:8000`).

### Cloudflare y el panel

**El dominio muestra un error 502 de Cloudflare.** El túnel funciona, pero no llega al panel. Revisa que el **Service URL** de la ruta sea `https://server:8000` con **No TLS Verify** activado (con `SERVER_TLS=false`, `http://server:8000`) y que el panel esté corriendo (`docker compose ps`).

**El túnel no se conecta.** Revisa el log: `docker compose logs cloudflared`. Comprueba que `COMPOSE_PROFILES=cloudflare` esté en el `.env` (sin eso, el contenedor no arranca) y que el token esté completo.

**Los agentes reciben 403 desde Cloudflare.** Si la respuesta es una página de Cloudflare (no del panel), alguna regla de seguridad de Cloudflare está bloqueando a clientes que no son navegadores (Access, reglas del WAF o protección contra bots). Exceptúa las rutas `/api/v1/` para el dominio del panel.

**Los eventos de Seguridad no aparecen en vivo.** La página igual se recarga sola cada 30 segundos.

### Cambié la contraseña de la base de datos en el `.env`

Postgres solo lee `POSTGRES_PASSWORD` la primera vez, cuando crea la base vacía; desde ahí la contraseña queda guardada en la propia base. Si la cambias después en el `.env`, el servidor manda la nueva, la base sigue esperando la anterior, y el log del servidor muestra `password authentication failed`. Hay dos formas de resolverlo:

**A. Instalación nueva, sin datos que conservar.** Borra solo el volumen de la base, para que se cree de nuevo con la contraseña nueva (el modelo de IA no se toca):

```bash
docker compose down
```

```bash
docker volume ls | grep db_data
```

Borra el volumen con el nombre que aparezca (por ejemplo `shinji-soc_db_data`). Esto borra la base y no se puede deshacer:

```bash
docker volume rm shinji-soc_db_data
```

```bash
docker compose up -d
```

La base queda vacía, así que el servidor vuelve a mostrar el código de instalación para crear la cuenta super admin.

**B. Ya tienes datos y quieres conservarlos.** Cambia la contraseña dentro de Postgres para que coincida con la del `.env`. Abre la consola de la base (desde adentro del contenedor no pide contraseña):

```bash
docker compose exec db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

Dentro de `psql`, escribe `\password shinjisoc` (o el usuario de tu `.env`; si también lo cambiaste, el usuario original). Pide la contraseña nueva dos veces y no queda en el historial de la terminal; escribe la misma del `.env` y sal con `\q`. Después aplica el `.env` a los contenedores:

```bash
docker compose up -d
```

En los dos casos, comprueba con `docker compose logs server | tail -5`: no tiene que aparecer `password authentication failed` ni "No se pudo conectar a la base de datos".

### Otros problemas

**El servidor no arranca: "Name or service not known" al conectar a la base.** Pasaba en versiones anteriores cuando la contraseña de la base tenía un `@`. Actualiza (`git pull` y `docker compose up -d --build`).

**No puedo iniciar sesión: "Cuenta bloqueada temporalmente".** Después de 5 intentos fallidos (contraseña o código), la cuenta se bloquea 5 minutos.

**El código del MFA siempre es inválido.** Casi siempre es la hora del teléfono: los códigos dependen del reloj. Activa la hora automática en el teléfono. Si perdiste el teléfono, ver el [manual de MFA](MFA.md#perdí-o-cambié-el-teléfono).

**Activé "Cookies solo por HTTPS" y ya no puedo entrar.** Se está entrando por `http://`. Entra por `https://`, o pon `SESSION_COOKIE_SECURE=false` en el `.env` y corre `docker compose up -d server`. Por `https://` las cookies ya van marcadas como seguras sin esa opción.

**El panel no arranca: "Falta el certificado".** Con `SERVER_TLS=true`, el panel necesita `certs/server/tls.crt` y `tls.key`. Créalos con `sudo bash scripts/tls_cert.sh && sudo docker compose up -d server`.

**"Demasiados intentos fallidos desde tu IP".** Después de 20 intentos fallidos de inicio de sesión desde una misma IP en 10 minutos, el panel la frena unos minutos, aunque se pruebe con usuarios distintos. Espera y vuelve a probar.

**Cerré sesión y se cerró también en el otro equipo.** Es a propósito: cerrar sesión, cambiar la contraseña o el MFA cierra las sesiones de esa cuenta en todos los dispositivos.

**La actualización automática no actualiza.** Mira `journalctl -u shinji-soc-update`. Los motivos más comunes: archivos del proyecto modificados a mano (`git status` los muestra; `git checkout -- archivo` los devuelve a la versión del repositorio) o una versión que falló y quedó marcada (se reintenta con `update.sh --retry`).

**"ports are not available" al levantar un contenedor.** Otro programa usa ese puerto, o Docker Desktop todavía no liberó el del contenedor anterior. Vuelve a correr el comando.

**Docker Desktop no arranca después de un corte de luz (Windows).** Si el log (`%LOCALAPPDATA%\Docker\log\host\com.docker.backend.exe.log`) dice `initializing Secrets Engine ... engine.sock`, cierra Docker Desktop, renombra la carpeta `%LOCALAPPDATA%\docker-secrets-engine` (por ejemplo a `docker-secrets-engine.bak`) y vuelve a abrirlo.

**La IA no da explicaciones o tarda mucho.** Comprueba que el modelo esté descargado (`docker compose exec ollama ollama list`) y revisa `docker compose logs server`: las respuestas que se rechazan quedan registradas como "Respuesta de IA invalida".

**Ver los logs de cualquier servicio:**

```bash
docker compose logs -f server
```

## 13. Actualizar desde versiones anteriores

### Mover el panel a /opt/shinji-soc

Desde diciembre de 2026 el panel se instala en `/opt/shinji-soc`. Una instalación en otra carpeta (por ejemplo `~/Shinji-SOC`, la del `git clone` de antes) sigue funcionando y se sigue actualizando sola; para pasarla a `/opt`:

1. Entra a la carpeta actual del panel (la tuya; abajo, el ejemplo `~/Shinji-SOC`) y actualiza primero, para tener el script:

   ```bash
   cd ~/Shinji-SOC
   ```

   ```bash
   sudo bash scripts/update.sh
   ```

2. Mira qué va a hacer (no cambia nada):

   ```bash
   sudo bash scripts/move_to_opt.sh --check
   ```

   Muestra el nombre del proyecto de Compose y sus volúmenes: son los de tu base de datos actual y no se tocan.

3. Muévelo:

   ```bash
   sudo bash scripts/move_to_opt.sh
   ```

   Detiene los contenedores, mueve la carpeta completa (código, `.env`, respaldos y base GeoIP), los levanta desde `/opt/shinji-soc`, comprueba que el panel responda y, si tenías la actualización automática, la vuelve a instalar con la ruta nueva. El panel queda sin servicio durante ese rato: en las pruebas, menos de 30 segundos.

4. Desde ahora, los comandos van en la carpeta nueva:

   ```bash
   cd /opt/shinji-soc
   ```

Los agentes no cambian: llegan al panel por su dirección, no por la carpeta.

**Por qué no se pierde la base:** Docker Compose nombra los volúmenes (la base de datos, el modelo de IA) con el nombre del proyecto, que sale del nombre de la carpeta: `Shinji-SOC` y `/opt/shinji-soc` dan los dos `shinji-soc`. Si tu carpeta tenía otro nombre, el script agrega al `.env` la línea `COMPOSE_PROJECT_NAME=` con el nombre de siempre antes de levantar nada, porque esa variable gana sobre el nombre de la carpeta ([Docker: nombre del proyecto](https://docs.docker.com/compose/how-tos/project-name/)). No renombres ni muevas la carpeta a mano sin hacer lo mismo.

**Si tu instalación usaba Caddy** (HTTPS integrado, ya quitado del proyecto): al actualizar, `docker compose up -d --remove-orphans` (o el script de actualización) quita su contenedor. Publica el panel con Cloudflare Tunnel (sección 5) y reinstala los agentes con la dirección nueva, sin el certificado de la CA ([guía del agente](AGENTE.md#reinstalar-actualizar-o-cambiar-la-dirección-del-panel)). Los volúmenes de Caddy quedan en Docker; para borrarlos, busca sus nombres con `docker volume ls | grep caddy` y bórralos con `docker volume rm`.

**Si tu instalación se llamaba Prox Secure:**

- **Servidor:** actualiza como siempre. La base, sus usuarios y los respaldos `proxsecure-*.dump` se conservan y se siguen listando y restaurando. Las sesiones abiertas se cierran una vez (cambió el nombre de la cookie). En las apps de autenticación, la cuenta sigue apareciendo como "Prox Secure" y sus códigos siguen sirviendo.
- **Agentes:** el agente anterior usa otro servicio, usuario y carpeta (`prox-secure-agent`, `/opt/prox-secure-agent`), y el instalador nuevo se niega a instalar mientras siga ahí. Quítalo con el `uninstall.sh` nuevo, que reconoce los dos nombres, e instala el nuevo con la misma API key:

  ```bash
  sudo grep API_KEY /opt/prox-secure-agent/.env
  ```

  ```bash
  curl -fsSL https://raw.githubusercontent.com/Andy1218100/Shinji-SOC/main/agent/uninstall.sh -o /tmp/uninstall.sh
  ```

  ```bash
  sudo bash /tmp/uninstall.sh --yes
  ```

  Después instala el agente nuevo (sección 6) con esa API key, y vuelve a usar **Dar acceso** en los logs que lo tenían: el usuario del agente cambió (`shinji-soc`).
