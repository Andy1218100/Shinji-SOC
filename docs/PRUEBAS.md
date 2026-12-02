# Guía de pruebas: eventos críticos y evidencia

Cómo generar, en un **laboratorio**, eventos críticos que Shinji SOC detecta, y cómo sacar la evidencia (reportes PDF y CSV). Sirve para demostrar el monitoreo con alertas y reportes de eventos críticos.

> Solo contra servidores de laboratorio tuyos. Los scripts de `tools/lab/` se niegan a atacar una IP pública salvo que lo confirmes, y el local borra todo lo que crea.

## Antes de empezar

1. **Agente instalado** en la VM de laboratorio (Ubuntu con Apache e iTop), reportando en **Monitoreo**.
2. **Ruta protegida:** en **Configuración > Detección de intrusos > Peticiones HTTP > Rutas protegidas**, escribe `/setup`. Cubre `/setup/` y también `/itop/setup/` si iTop está en una subcarpeta.
3. **Formato de log de Apache:** el agente lee el formato `combined`. En la VM:

   ```bash
   grep -R "CustomLog" /etc/apache2/sites-enabled/
   ```

   Cada sitio debe terminar en `combined`, por ejemplo `CustomLog ${APACHE_LOG_DIR}/access.log combined`. Si dice `common` u otro, cámbialo a `combined` y recarga Apache (`sudo systemctl reload apache2`).
4. **Bloqueo automático:** el laboratorio usa IPs privadas, que el panel no bloquea solo. Para probarlo, activa **Configuración > Bloqueo de IPs > También IPs privadas**. Así la fuerza bruta del paso 3 bloquea la IP atacante 5 min y el paso 4 (login) no entra: corre primero el script sin esa opción, o espera 5 min, o desbloquea en **Seguridad > IPs bloqueadas**. Si agregas la IP de la máquina atacante a **Seguridad > Lista blanca**, no se bloquea sola (sirve para mostrar la lista blanca).
5. **Notificaciones** (opcional): con Telegram, ntfy o correo configurados, cada evento crítico avisa. Los eventos del propio host (puertos, sudo, cuentas) avisan después del análisis de la IA.
6. Desde la máquina atacante (por ejemplo Kali): `sudo apt install sshpass curl`.

## Eventos y cómo generarlos

| # | Evento en el panel | Severidad | Cómo se genera | Script |
|---|---|---|---|---|
| 1 | Acceso a una ruta protegida | Crítico | `curl http://IP_LAB/setup/` (o `/itop/setup/`) | remoto, paso 2 |
| 2 | Fuerza bruta por SSH | Crítico (intentó con root) | 6 claves incorrectas para `root` | remoto, paso 3 |
| 3 | Login exitoso después de varios fallos | Crítico | login correcto desde la IP que venía fallando | remoto, paso 4 |
| 4 | Login exitoso desde una IP que antes atacó la web | Crítico | el mismo login, desde la IP que hizo los pasos 1 y 2 | remoto, paso 4 |
| 5 | Puerto nuevo en escucha (`nc`) | Crítico | `nc -l 4444` durante 2 minutos | local, paso 1 |
| 6 | sudo fallido de una cuenta sin permiso | Crítico | `sudo` de una cuenta que no está en sudoers | local, paso 3 |
| 7 | Usuario agregado a un grupo con privilegios | Crítico | `usermod -aG sudo` | local, paso 4 |
| 8 | Cuenta de usuario nueva con UID 0 | Crítico | `useradd -o -u 0` | local, `--uid0` |
| 9 | Host sin reportar | Crítico (aviso y disponibilidad) | detener el agente más de 3 minutos | a mano |

Además quedan eventos de advertencia (escaneo de rutas web, cuenta nueva normal, servicio caído) que también salen en los reportes.

### Bloqueos con duración y escalado

Con **También IPs privadas** activado:

1. Corre el paso 3 del script remoto (fuerza bruta). El evento sale como "Bloqueada sola 5 min" y la IP aparece en **Seguridad > IPs bloqueadas** con su vencimiento y "1er bloqueo en 30 días".
2. Espera a que venza (unos 5 min y medio): la IP sale de la lista y el agente la desbloquea.
3. Repite el paso 3. Es el 2o bloqueo: sigue siendo de 5 min, y el evento dice "La escalera sugiere 30 min". En **IPs bloqueadas**, **Alargar** con 30 min (sugerido) cambia el vencimiento.
4. En una alerta que espera tu decisión, elige la duración (por ejemplo 6 horas) junto a **Bloquear**. El reporte PDF del incidente dice quién aprobó y por cuánto tiempo.

### Desde la máquina atacante

```bash
export LAB_SSH_USER=usuario_de_prueba
export LAB_SSH_PASS='su_clave'
bash tools/lab/ataques_remotos.sh IP_LAB /itop
```

El segundo argumento es la ruta de iTop (vacío si está en la raíz). Sin `LAB_SSH_USER` y `LAB_SSH_PASS`, el paso 4 se omite. Si la IP atacante queda bloqueada antes del paso 4, desbloquéala: si fue el panel (bloqueo automático), en **Seguridad > IPs bloqueadas**; si fue el jail `sshd` de fail2ban de la VM, con `sudo fail2ban-client set sshd unbanip IP_ATACANTE`.

### En la VM de laboratorio

```bash
sudo bash tools/lab/eventos_locales.sh --uid0
```

Abre el puerto 4444 con `nc` (si no está: `sudo apt install netcat-openbsd`), crea la cuenta `shinji-prueba`, la hace fallar con `sudo`, la agrega al grupo `sudo` y, con `--uid0`, crea `shinjitoor` con UID 0. Al terminar borra las cuentas y cierra el puerto.

Si corres el script local dentro de la hora siguiente al paso 4 del remoto, el evento 7 queda además **correlacionado**: "N min después de un login exitoso después de varios fallos desde IP".

### Host sin reportar

```bash
sudo systemctl stop shinji-soc-agent
# esperar más de 3 minutos (HOST_OFFLINE_SECONDS, 180 s por defecto)
sudo systemctl start shinji-soc-agent
```

El panel avisa "sin reportar" como crítico y, al volver, "volvió a reportar". En **Monitoreo** el host sale "Sin reportar" y la caída baja su disponibilidad de 30 días.

## Evidencia

1. **Por evento:** en **Seguridad > Alertas**, cada alerta tiene **Reporte PDF**: identificación, evidencia, análisis de la IA, respuesta (quién aprobó y qué hizo el agente) y línea de tiempo.
2. **Listado:** en **Seguridad > Reportes**, elige el día de la prueba en "Desde" y "Hasta" y "Solo críticos". **Descargar PDF** trae el resumen por tipo, la disponibilidad de cada host y la tabla de eventos. **Descargar CSV** trae lo mismo para Excel.
3. **Respuesta:** aprueba al menos un bloqueo (por ejemplo la IP del evento 1). El reporte del incidente muestra quién lo aprobó, cuándo y el resultado del agente.
4. Capturas de **Seguridad > Ataques en vivo** durante el ataque remoto (mapa, contadores e intentos en vivo).

## Límites conocidos

- **Logins fallidos de iTop:** no se detectan por separado. En iTop 3.2 el login fallido vuelve a mostrar el formulario con HTTP 200, igual que muchas páginas normales (`LoginWebPage` y `LoginForm` en [application/loginwebpage.class.inc.php](https://github.com/Combodo/iTop/blob/support/3.2/application/loginwebpage.class.inc.php) y [application/loginform.class.inc.php](https://github.com/Combodo/iTop/blob/support/3.2/application/loginform.class.inc.php)). El usuario y la clave van en el cuerpo del POST, que el log de Apache no guarda. En esos archivos no hay un registro de logins fallidos (`login_debug` registra los pasos del login sin el usuario). Lo que sí se detecta: la fuerza bruta HTTP por volumen (umbral de peticiones por minuto) y, con el WAF, los ataques en esas peticiones.
- **Eventos del sistema desde auth.log:** si el host no tiene journal legible, sudo, su y las cuentas se leen de `/var/log/auth.log`. Los servicios caídos solo salen del journal.
