#!/usr/bin/env bash
# Certificado HTTPS del panel, firmado por una CA propia de esta instalacion.
#
#   sudo bash scripts/tls_cert.sh            # lo crea si falta y lo renueva si hace falta
#   sudo bash scripts/tls_cert.sh --renew    # certificado nuevo ahora (misma CA)
#   sudo bash scripts/tls_cert.sh --check    # solo muestra el estado, no cambia nada
#
# Lo corre el instalador y, cada hora, la actualizacion automatica
# (scripts/update.sh). Archivos, en certs/ dentro del proyecto:
#   ca.key, ca.crt             la CA (10 anos). ca.key no sale de este equipo.
#   server/tls.crt, tls.key    el certificado del panel (825 dias)
#   server/ca.crt              copia de ca.crt: el panel la publica en /ca.crt
#                              para que los agentes y navegadores confien en el
# El contenedor server solo monta certs/server (sin la clave de la CA).
#
# Se renueva solo cuando faltan menos de 30 dias o cuando el equipo tiene un
# nombre o una IP que el certificado no cubre. Un certificado propio (no
# firmado por esta CA, por ejemplo uno de Let's Encrypt copiado en
# server/tls.crt) no se toca nunca, salvo con --renew.
#
# Nombres extra (un dominio, otra IP): TLS_EXTRA_NAMES en el .env, separados
# por coma. Ej: TLS_EXTRA_NAMES=panel.midominio.com,10.8.0.1
#
# Salida: la ultima linea es "tls_cert: creado", "tls_cert: renovado",
# "tls_cert: vigente" o "tls_cert: propio". Codigo 0 si todo salio bien.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIR="$REPO/certs"
SRV="$DIR/server"
CA_DAYS=3650
LEAF_DAYS=825      # tope de Apple para certificados de una CA agregada a mano
RENEW_DAYS=30

mode=auto
case "${1:-}" in
  "") ;;
  --renew) mode=renew ;;
  --check) mode=check ;;
  -h|--help) sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) echo "Opcion desconocida: $1 (ver --help)" >&2; exit 2 ;;
esac

command -v openssl >/dev/null || { echo "Falta openssl (apt install openssl)" >&2; exit 1; }
if [ "$mode" != check ] && [ "$EUID" -ne 0 ]; then
  echo "Corre como root: sudo bash scripts/tls_cert.sh" >&2
  exit 1
fi

# --- nombres que tiene que cubrir el certificado -----------------------------
env_value() {  # valor de una variable del .env, sin comillas
  [ -f "$REPO/.env" ] || return 0
  sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$REPO/.env" | tail -n1 | sed "s/^[\"']//; s/[\"'][[:space:]]*$//; s/[[:space:]]*$//"
}

wanted_names() {
  local h fqdn extra n
  echo "DNS:localhost"
  echo "IP:127.0.0.1"
  echo "IP:0:0:0:0:0:0:0:1"
  h=$(hostname 2>/dev/null || true)
  [ -n "$h" ] && echo "DNS:$h"
  fqdn=$(hostname -f 2>/dev/null || true)
  [[ -n "$fqdn" && "$fqdn" == *.* && "$fqdn" != "$h" ]] && echo "DNS:$fqdn"
  # IPv4 de las interfaces del equipo, sin las de Docker/Podman. Las IPv6
  # no: las temporales cambian solas y renovarian el certificado a cada
  # rato (una IPv6 fija va en TLS_EXTRA_NAMES).
  if command -v ip >/dev/null; then
    ip -o -4 addr show scope global 2>/dev/null \
      | awk '$2 !~ /^(docker|br-|veth|cni|podman|virbr|flannel|cali|lxc)/ {split($4, a, "/"); print "IP:" a[1]}'
  fi
  extra=$(env_value TLS_EXTRA_NAMES)
  IFS=',' read -ra parts <<< "$extra"
  for n in "${parts[@]}"; do
    n=$(echo "$n" | tr -d '[:space:]')
    [ -z "$n" ] && continue
    if [[ "$n" =~ ^[0-9.]+$ ]]; then echo "IP:$n"
    elif [[ "$n" == *:* ]]; then echo "IP:$(expand_ipv6 "$n")"
    elif [[ "$n" =~ ^[A-Za-z0-9*]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then echo "DNS:$n"
    else echo "Aviso: TLS_EXTRA_NAMES tiene un nombre invalido, se ignora: $n" >&2
    fi
  done
}

# openssl muestra las IPv6 completas y sin ceros a la izquierda
# (0:0:0:0:0:0:0:1); se normalizan igual para poder comparar.
expand_ipv6() {
  python3 - "$1" 2>/dev/null <<'PY' || echo "$1"
import ipaddress, sys
a = ipaddress.ip_address(sys.argv[1]).exploded.split(":")
print(":".join(p.lstrip("0") or "0" for p in a).upper())
PY
}

cert_names() {  # SAN de un certificado, uno por linea, como "DNS:x" / "IP:y"
  openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null \
    | tail -n +2 | tr ',' '\n' | sed 's/^[[:space:]]*//; s/IP Address:/IP:/' | grep -v '^$' || true
}

missing_names() {  # nombres que el equipo tiene y el certificado no
  local have
  have=$(cert_names "$SRV/tls.crt")
  wanted_names | sort -u | while read -r n; do
    grep -qxF "$n" <<< "$have" || echo "$n"
  done
}

ours() {  # el certificado del panel lo firmo esta CA
  [ -f "$DIR/ca.crt" ] && [ -f "$SRV/tls.crt" ] \
    && openssl verify -CAfile "$DIR/ca.crt" "$SRV/tls.crt" >/dev/null 2>&1
}

days_left() {
  local end
  end=$(openssl x509 -in "$1" -noout -enddate 2>/dev/null | cut -d= -f2)
  [ -z "$end" ] && { echo -1; return; }
  echo $(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
}

# --- solo mirar ---------------------------------------------------------------
if [ "$mode" = check ]; then
  if [ ! -f "$SRV/tls.crt" ]; then echo "No hay certificado en $SRV/tls.crt."; echo "tls_cert: falta"; exit 1; fi
  echo "Certificado: $SRV/tls.crt"
  openssl x509 -in "$SRV/tls.crt" -noout -subject -issuer -enddate
  echo "Vence en $(days_left "$SRV/tls.crt") dias."
  echo "Nombres: $(cert_names "$SRV/tls.crt" | paste -sd ' ')"
  if ours; then
    m=$(missing_names | paste -sd ' ')
    [ -n "$m" ] && echo "No cubre: $m (se renueva solo en la proxima pasada)"
    echo "tls_cert: vigente"
  else
    echo "Es un certificado propio (no lo firmo la CA de esta instalacion): no se renueva solo."
    echo "tls_cert: propio"
  fi
  exit 0
fi

umask 077
mkdir -p "$SRV"
chmod 700 "$DIR"
chmod 755 "$SRV"   # el contenedor lo monta; las claves siguen en 600

# --- la CA ----------------------------------------------------------------------
if [ ! -f "$DIR/ca.key" ] || [ ! -f "$DIR/ca.crt" ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$DIR/ca.key.tmp"
  openssl req -x509 -new -key "$DIR/ca.key.tmp" -sha256 -days "$CA_DAYS" \
    -subj "/O=Shinji SOC/CN=Shinji SOC CA $(hostname 2>/dev/null || echo panel)" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -out "$DIR/ca.crt.tmp"
  mv "$DIR/ca.key.tmp" "$DIR/ca.key"
  mv "$DIR/ca.crt.tmp" "$DIR/ca.crt"
  chmod 600 "$DIR/ca.key"
  chmod 644 "$DIR/ca.crt"
fi

# --- decidir si hace falta un certificado nuevo -------------------------------
reason=""
if [ ! -f "$SRV/tls.crt" ] || [ ! -f "$SRV/tls.key" ]; then
  reason=creado
elif [ "$mode" = renew ]; then
  reason=renovado
elif ! ours; then
  cp "$DIR/ca.crt" "$SRV/ca.crt"; chmod 644 "$SRV/ca.crt"
  echo "El certificado de $SRV/tls.crt no lo firmo la CA de esta instalacion: es uno propio y no se toca."
  echo "tls_cert: propio"
  exit 0
elif [ "$(days_left "$SRV/tls.crt")" -lt "$RENEW_DAYS" ]; then
  reason=renovado
  echo "Vence en $(days_left "$SRV/tls.crt") dias."
else
  m=$(missing_names | paste -sd ' ')
  if [ -n "$m" ]; then
    reason=renovado
    echo "El certificado no cubre: $m"
  fi
fi

if [ -z "$reason" ]; then
  cp "$DIR/ca.crt" "$SRV/ca.crt"; chmod 644 "$SRV/ca.crt"
  echo "tls_cert: vigente"
  exit 0
fi

# --- emitir -----------------------------------------------------------------------
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
san=$(wanted_names | sort -u | paste -sd ',')
cat > "$tmp/ext.cnf" <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$san
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/tls.key"
openssl req -new -key "$tmp/tls.key" -subj "/O=Shinji SOC/CN=$(hostname 2>/dev/null || echo panel)" -out "$tmp/tls.csr"
openssl x509 -req -in "$tmp/tls.csr" -CA "$DIR/ca.crt" -CAkey "$DIR/ca.key" -CAcreateserial \
  -CAserial "$DIR/ca.srl" -days "$LEAF_DAYS" -sha256 -extfile "$tmp/ext.cnf" -out "$tmp/leaf.crt" 2>/dev/null
# El navegador y los agentes reciben el certificado con la CA detras.
cat "$tmp/leaf.crt" "$DIR/ca.crt" > "$tmp/tls.crt"
openssl verify -CAfile "$DIR/ca.crt" "$tmp/leaf.crt" >/dev/null

install -m 600 "$tmp/tls.key" "$SRV/tls.key"
install -m 644 "$tmp/tls.crt" "$SRV/tls.crt"
install -m 644 "$DIR/ca.crt" "$SRV/ca.crt"
echo "Nombres del certificado: ${san//,/ }"
echo "tls_cert: $reason"
