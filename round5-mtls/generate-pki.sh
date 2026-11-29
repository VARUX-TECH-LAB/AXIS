#!/bin/sh
set -eu

out=/pki
rm -f "$out"/*.crt "$out"/*.key "$out"/*.csr "$out"/*.srl "$out"/*.ext

make_ca() {
  name="$1"
  cn="$2"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$out/$name.key"
  openssl req -x509 -new -sha256 -days 2 -key "$out/$name.key" -subj "/CN=$cn" -out "$out/$name.crt"
}

make_leaf() {
  name="$1"
  cn="$2"
  ca="$3"
  eku="$4"
  san="$5"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$out/$name.key"
  openssl req -new -sha256 -key "$out/$name.key" -subj "/CN=$cn" -out "$out/$name.csr"
  {
    echo "basicConstraints=critical,CA:FALSE"
    echo "keyUsage=critical,digitalSignature,keyEncipherment"
    echo "extendedKeyUsage=$eku"
    if [ -n "$san" ]; then echo "subjectAltName=$san"; fi
  } > "$out/$name.ext"
  openssl x509 -req -sha256 -days 2 -in "$out/$name.csr" \
    -CA "$out/$ca.crt" -CAkey "$out/$ca.key" -CAcreateserial \
    -extfile "$out/$name.ext" -out "$out/$name.crt"
}

make_ca trusted-server-ca axis-round5-trusted-server-ca
make_ca untrusted-server-ca axis-round5-untrusted-server-ca
make_ca trusted-client-ca axis-round5-trusted-client-ca
make_ca untrusted-client-ca axis-round5-untrusted-client-ca

make_leaf pg-trusted axis-round5-postgres trusted-server-ca serverAuth "DNS:pg-trusted,DNS:round5-postgres,DNS:localhost,IP:127.0.0.1"
make_leaf pg-untrusted axis-round5-postgres untrusted-server-ca serverAuth "DNS:pg-untrusted,DNS:localhost,IP:127.0.0.1"
make_leaf pg-mismatch axis-round5-wrong-host trusted-server-ca serverAuth "DNS:wrong-hostname.invalid"
make_leaf axis-proxy axis-round5-proxy trusted-server-ca serverAuth "DNS:axis-positive,DNS:axis-native-untrusted,DNS:axis-native-mismatch,DNS:localhost,IP:127.0.0.1"
make_leaf axis-upstream axis_executor trusted-client-ca clientAuth ""
make_leaf axis-upstream-untrusted axis_executor untrusted-client-ca clientAuth ""
make_leaf proxy-client axis-client trusted-client-ca clientAuth ""
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$out/mismatched-client.key"

chmod 600 "$out"/*.key
chmod 644 "$out"/*.crt
