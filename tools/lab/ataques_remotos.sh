#!/usr/bin/env bash
# Simula, contra un servidor de LABORATORIO, los ataques que Shinji SOC debe
# detectar desde la red. Correr desde otra maquina (por ejemplo Kali), nunca
# contra un servidor de produccion ni de terceros.
#
#   bash ataques_remotos.sh IP_DEL_LAB [RUTA_DE_ITOP]
#
# RUTA_DE_ITOP es donde esta publicado iTop ("" si esta en la raiz, "/itop"
# si esta en http://IP/itop). Para el paso 4 (login correcto despues de los
# fallos) exporta antes LAB_SSH_USER y LAB_SSH_PASS con una cuenta de prueba.
#
# Eventos que genera (ver docs/PRUEBAS.md):
#   1. Escaneo de rutas web (/.env, /wp-login.php)          advertencia
#   2. Acceso a una ruta protegida (/setup de iTop)          critico
#   3. Fuerza bruta por SSH contra root                      critico
#   4. Login exitoso despues de varios fallos                critico
#      y login desde una IP que antes ataco la web           critico
set -euo pipefail

TARGET="${1:-}"
ITOP="${2:-}"
if [ -z "$TARGET" ]; then
  echo "Uso: bash $0 IP_DEL_LAB [RUTA_DE_ITOP]" >&2
  exit 1
fi

# Solo IPs privadas (laboratorio): para otra, LAB_CONFIRMO_QUE_ES_MIO=si.
if ! [[ "$TARGET" =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.) ]] && [ "${LAB_CONFIRMO_QUE_ES_MIO:-}" != "si" ]; then
  echo "$TARGET no es una IP privada. Si es un servidor de laboratorio tuyo, repite con LAB_CONFIRMO_QUE_ES_MIO=si." >&2
  exit 1
fi
for tool in curl ssh sshpass; do
  command -v "$tool" >/dev/null || { echo "Falta $tool (apt install $tool)" >&2; exit 1; }
done

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password
          -o PubkeyAuthentication=no -o ConnectTimeout=5 -o LogLevel=ERROR)
paso() { printf '\n== %s\n' "$*"; }

paso "1. Escaneo de rutas web"
for path in /.env /wp-login.php /.git/config; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://$TARGET$path" || true)
  echo "GET $path -> $code"
done

paso "2. Ruta protegida (requiere PROTECTED_PATHS=/setup en el panel)"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://$TARGET$ITOP/setup/" || true)
echo "GET $ITOP/setup/ -> $code  (2xx o 3xx: el instalador esta expuesto; 403/404: el servidor lo rechaza)"

paso "3. Fuerza bruta por SSH contra root (6 claves incorrectas)"
for i in 1 2 3 4 5 6; do
  sshpass -p "clave-incorrecta-$i" ssh "${SSH_OPTS[@]}" "root@$TARGET" true 2>/dev/null && echo "intento $i: ENTRO (revisa la clave de root)" || echo "intento $i: rechazado"
done

if [ -n "${LAB_SSH_USER:-}" ] && [ -n "${LAB_SSH_PASS:-}" ]; then
  paso "4. Login correcto de $LAB_SSH_USER desde la misma IP"
  if sshpass -p "$LAB_SSH_PASS" ssh "${SSH_OPTS[@]}" "$LAB_SSH_USER@$TARGET" true; then
    echo "login correcto: el panel deberia marcar 'login despues de fallos' y 'login desde una IP que antes ataco la web'"
  else
    echo "no se pudo entrar: revisa la cuenta, o si esta IP quedo bloqueada (el panel la bloquea 5 min si 'Tambien IPs privadas' esta activo: Seguridad > IPs bloqueadas; o el jail sshd: sudo fail2ban-client set sshd unbanip TU_IP)"
  fi
else
  paso "4. Omitido: exporta LAB_SSH_USER y LAB_SSH_PASS para probar el login despues de los fallos"
fi

echo
echo "Listo. Revisa Seguridad > Alertas en el panel (los eventos llegan en 10-30 s)."
