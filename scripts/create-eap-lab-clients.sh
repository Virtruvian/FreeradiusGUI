#!/bin/bash
# Test CA only. Private CA key remains on the host. Output is a new private fixture directory.
set -euo pipefail
umask 077
test "$#" -eq 1 || { echo "Usage: bash $0 TEST_CA_DIRECTORY" >&2; exit 2; }
ca=$(realpath "$1")
test -f "$ca/test-root.crt" && test -f "$ca/test-root.key"
openssl x509 -in "$ca/test-root.crt" -noout -subject -nameopt RFC2253 | grep -Fxq 'subject=CN=FreeradiusUI Test Root CA'
out=$(mktemp -d "$ca/eap-lab.XXXXXXXX")
trap 'rm -rf -- "$out"' EXIT
cp "$ca/test-root.crt" "$out/server-root.crt"
cat > "$out/client.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EOF
for kind in allowed denied; do
    if [ "$kind" = allowed ]; then cn=freeradiusui-lab-client; else cn=freeradiusui-lab-denied; fi
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -subj "/CN=$cn" -keyout "$out/$kind.key" -out "$out/$kind.csr" >&2
    openssl x509 -req -in "$out/$kind.csr" -CA "$ca/test-root.crt" -CAkey "$ca/test-root.key" \
        -set_serial "0x$(openssl rand -hex 16)" -days 7 -sha256 -extfile "$out/client.ext" -out "$out/$kind.crt" >&2
    openssl verify -purpose sslclient -CAfile "$ca/test-root.crt" "$out/$kind.crt" >&2
done
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -days 7 -subj /CN=freeradiusui-lab-client -keyout "$out/untrusted.key" -out "$out/untrusted.crt" \
    -addext basicConstraints=critical,CA:FALSE -addext keyUsage=critical,digitalSignature \
    -addext extendedKeyUsage=clientAuth >&2
trap - EXIT
printf '%s\n' "$out"
