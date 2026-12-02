#!/bin/sh
# Generates the two secrets Netventory needs. Existing files are never overwritten.
set -eu
cd "$(dirname "$0")"
umask 077
mkdir -p secrets
gen() { # $1 file, $2 bytes
  if [ -s "secrets/$1" ]; then echo "secrets/$1 exists – kept"; return; fi
  if command -v openssl >/dev/null 2>&1; then openssl rand -base64 "$2" | tr -d '\n' > "secrets/$1"
  else head -c "$2" /dev/urandom | base64 | tr -d '\n' > "secrets/$1"; fi
  echo "created secrets/$1"
}
gen db_password 33
gen encryption_key 32
# Containers run as non-root (65532 / 70) and must be able to read the files.
chmod 0444 secrets/db_password secrets/encryption_key
echo "Back up secrets/encryption_key – without it stored connector credentials cannot be decrypted."
