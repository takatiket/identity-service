#!/usr/bin/env bash
# Membuat CA internal + sertifikat server identity-service + sertifikat klien per
# service pemanggil, untuk mTLS pada listener internal (:9082).
#
#   scripts/gen-internal-certs.sh <outdir> <caller-cn>...
#   scripts/gen-internal-certs.sh certs/internal backoffice-service order-service
#
# Hasil di <outdir>:
#   ca.pem / ca.key                 CA internal. ca.key JANGAN dibagikan; simpan offline setelah selesai.
#   identity-service.pem / .key     sertifikat server (SAN: identity-service, localhost, 127.0.0.1)
#   <caller>.pem / <caller>.key     sertifikat klien; CN = nama caller yang masuk INTERNAL_ALLOWED_CALLERS
#
# Variabel: DAYS (masa berlaku sertifikat daun, default 90), CA_DAYS (default 3650),
#           SERVER_CN (default identity-service), EXTRA_SANS (mis. "DNS:identity.internal").
# Gunakan CA ini HANYA untuk lalu lintas internal: siapa pun yang punya sertifikat dari CA
# ini dan CN di allowlist bisa memanggil API internal.
set -euo pipefail

usage() { sed -n '2,17p' "$0"; exit 2; }
[ $# -ge 2 ] || usage

OUT=$1; shift
DAYS=${DAYS:-90}
CA_DAYS=${CA_DAYS:-3650}
SERVER_CN=${SERVER_CN:-identity-service}
EXTRA_SANS=${EXTRA_SANS:-}

command -v openssl >/dev/null || { echo "openssl tidak ditemukan" >&2; exit 1; }

for cn in "$SERVER_CN" "$@"; do
  [[ $cn =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "CN tidak valid: '$cn' (huruf, angka, . _ -)" >&2; exit 1; }
done

umask 077
mkdir -p "$OUT"
if [ -e "$OUT/ca.key" ]; then
  echo "$OUT/ca.key sudah ada. Hapus dulu bila memang ingin membuat CA baru (semua sertifikat lama jadi tidak berlaku)." >&2
  exit 1
fi

TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

newkey() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1" 2>/dev/null; }

# --- CA ---
newkey "$OUT/ca.key"
cat >"$TMP/ca.ext" <<EXT
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EXT
openssl req -new -x509 -key "$OUT/ca.key" -sha256 -days "$CA_DAYS" \
  -subj "/CN=eventku-internal-ca" -extensions v3_ca \
  -config <(printf '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=eventku-internal-ca\n[v3_ca]\n%s\n' "$(cat "$TMP/ca.ext")") \
  -out "$OUT/ca.pem"

# issue <cn> <serverAuth|clientAuth> <san-list|"">
issue() {
  local cn=$1 eku=$2 sans=$3
  newkey "$OUT/$cn.key"
  openssl req -new -key "$OUT/$cn.key" -subj "/CN=$cn" -out "$TMP/$cn.csr"
  {
    echo "basicConstraints = critical, CA:FALSE"
    echo "keyUsage = critical, digitalSignature"
    echo "extendedKeyUsage = $eku"
    echo "subjectKeyIdentifier = hash"
    echo "authorityKeyIdentifier = keyid"
    [ -z "$sans" ] || echo "subjectAltName = $sans"
  } >"$TMP/$cn.ext"
  openssl x509 -req -in "$TMP/$cn.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" -CAcreateserial \
    -CAserial "$TMP/ca.srl" -sha256 -days "$DAYS" -extfile "$TMP/$cn.ext" -out "$OUT/$cn.pem" 2>/dev/null
}

SERVER_SANS="DNS:$SERVER_CN,DNS:localhost,IP:127.0.0.1${EXTRA_SANS:+,$EXTRA_SANS}"
issue "$SERVER_CN" serverAuth "$SERVER_SANS"
for caller in "$@"; do
  [ "$caller" != "$SERVER_CN" ] || { echo "caller tidak boleh sama dengan CN server ($SERVER_CN)" >&2; exit 1; }
  issue "$caller" clientAuth ""
done

chmod 600 "$OUT"/*.key
chmod 644 "$OUT"/*.pem
echo "Sertifikat dibuat di $OUT (daun berlaku $DAYS hari):"
ls -1 "$OUT"
echo
echo "Set di identity-service:"
echo "  INTERNAL_TLS_CERT_FILE=$OUT/$SERVER_CN.pem"
echo "  INTERNAL_TLS_KEY_FILE=$OUT/$SERVER_CN.key"
echo "  INTERNAL_TLS_CA_FILE=$OUT/ca.pem"
echo "  INTERNAL_ALLOWED_CALLERS=$(IFS=,; echo "$*")"
