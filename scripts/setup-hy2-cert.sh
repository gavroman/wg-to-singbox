#!/usr/bin/env bash
# Готовит сертификат Hysteria 2 в контейнере 3x-ui и сохраняет публичный PEM локально.
set -euo pipefail

SSH_TARGET=''
SSH_PASSWORD=''
SSH_KEY=''
SSH_PORT=22
OUTPUT_FILE=''

usage() {
  cat <<'USAGE'
Использование:
  ./setup-hy2-cert.sh -s user@host -o FILE [параметры]

  -s user@host  SSH-сервер (также поддерживает alias из ~/.ssh/config)
  -p PASSWORD   SSH-пароль; без него используются SSH-ключи/agent/config
  -i FILE       файл SSH-ключа
  -S PORT       SSH-порт (по умолчанию 22)
  -o FILE       локальный путь к публичному сертификату, относительно текущего каталога
  -h            справка

Пример:
  ./scripts/setup-hy2-cert.sh -s root@95.182.88.84 -o ./configs/certs/3x-riga.pem

Нужен запущенный контейнер 3x-ui с томом /root/cert. Для сертификата используется
IP или DNS-имя SSH-сервера (HostName в конфиге SSH). Укажи адрес подключения к VPN.
При первом запуске создаются /root/cert/hysteria2/server.key и server.crt на 365 дней.
Повторный запуск проверяет пару и сохраняет тот же публичный PEM. Несовпадение
с локальным сертификатом или просроченный сертификат приводят к ошибке.
USAGE
}

fail() { printf 'Ошибка: %s\n' "$*" >&2; exit 1; }
valid_port() {
  [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 ))
}

while getopts ':s:p:i:S:o:h' opt; do
  case "$opt" in
    s) SSH_TARGET=$OPTARG ;;
    p) SSH_PASSWORD=$OPTARG ;;
    i) SSH_KEY=$OPTARG ;;
    S) SSH_PORT=$OPTARG ;;
    o) OUTPUT_FILE=$OPTARG ;;
    h) usage; exit 0 ;;
    :) fail "флаг -$OPTARG требует значение" ;;
    *) usage >&2; exit 1 ;;
  esac
done
shift "$((OPTIND - 1))"
[[ $# == 0 ]] || fail 'лишние позиционные аргументы'
[[ -n "$SSH_TARGET" && "$SSH_TARGET" != -* ]] || fail 'задай -s user@host'
[[ -n "$OUTPUT_FILE" && "$OUTPUT_FILE" != */ ]] || fail 'задай -o с путём к файлу'
valid_port "$SSH_PORT" || fail 'SSH-порт должен быть от 1 до 65535'
SSH_PORT=$((10#$SSH_PORT))
command -v ssh >/dev/null 2>&1 || fail 'не найден ssh'
if [[ -n "$SSH_KEY" ]]; then
  [[ -r "$SSH_KEY" ]] || fail "SSH-ключ недоступен: $SSH_KEY"
fi
if [[ -n "$SSH_PASSWORD" ]]; then
  command -v sshpass >/dev/null 2>&1 || fail 'для SSH-пароля установи sshpass'
fi

SSH_OPTS=(-T -p "$SSH_PORT" -o StrictHostKeyChecking=accept-new)
if [[ -n "$SSH_KEY" ]]; then SSH_OPTS+=(-i "$SSH_KEY"); fi

run_remote() {
  if [[ -n "$SSH_PASSWORD" ]]; then
    SSHPASS="$SSH_PASSWORD" sshpass -e ssh "${SSH_OPTS[@]}" "$SSH_TARGET" 'bash -s'
  else
    ssh "${SSH_OPTS[@]}" "$SSH_TARGET" 'bash -s'
  fi
}

# ssh -G только раскрывает локальный HostName для subjectAltName сертификата.
cert_host=$(ssh -G "${SSH_OPTS[@]}" "$SSH_TARGET" | awk '$1 == "hostname" { print $2 }')
cert_host=${cert_host#\[}
cert_host=${cert_host%\]}
[[ "$cert_host" =~ ^[a-zA-Z0-9.:-]+$ ]] || fail 'SSH HostName должен быть IP или DNS-именем'

remote_script() {
  printf 'CERT_HOST=%q\n' "$cert_host"
  cat <<'REMOTE'
set -euo pipefail
mount=$(docker container inspect --format '{{range .Mounts}}{{if eq .Destination "/root/cert"}}{{.RW}}{{end}}{{end}}' 3x-ui)
[[ "$mount" == true ]] || { echo 'Нужен доступный для записи том /root/cert в 3x-ui' >&2; exit 1; }
docker exec -i 3x-ui bash -s -- "$CERT_HOST" <<'CONTAINER'
set -euo pipefail
umask 077
cd /root/cert
if [[ "$1" == *:* || "$1" =~ ^[0-9.]+$ ]]; then
  san="IP:$1"
  verify=(-verify_ip "$1")
else
  san="DNS:$1"
  verify=(-verify_hostname "$1")
fi

if [[ ! -e hysteria2 ]]; then
  stage=$(mktemp -d "$PWD/.hy2.XXXXXX")
  trap 'rm -rf "$stage"' EXIT
  mkdir "$stage/hysteria2"
  openssl req -new -x509 -sha256 -days 365 -nodes \
    -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -subj '/CN=Hysteria 2' -addext "subjectAltName=$san" \
    -addext 'basicConstraints=critical,CA:FALSE' -addext 'extendedKeyUsage=serverAuth' \
    -keyout "$stage/hysteria2/server.key" -out "$stage/hysteria2/server.crt"
  # Публикуем всю пару одним rename в том же томе. Другой запуск мог успеть первым.
  mv "$stage/hysteria2" . || [[ -d hysteria2 ]]
fi

cd hysteria2
[[ -s server.key && -s server.crt ]] || { echo 'В /root/cert/hysteria2 неполная пара ключа и сертификата' >&2; exit 1; }
openssl verify -purpose sslserver "${verify[@]}" -CAfile server.crt server.crt >&2
key_pub=$(openssl pkey -in server.key -pubout)
cert_pub=$(openssl x509 -in server.crt -noout -pubkey)
[[ "$key_pub" == "$cert_pub" ]] || { echo 'Приватный ключ не соответствует сертификату' >&2; exit 1; }
openssl x509 -in server.crt -outform PEM
CONTAINER
REMOTE
}

command -v openssl >/dev/null 2>&1 || fail 'не найден openssl'
[[ "$OUTPUT_FILE" == /* ]] || OUTPUT_FILE="$PWD/$OUTPUT_FILE"
[[ ! -L "$OUTPUT_FILE" && ( ! -e "$OUTPUT_FILE" || -f "$OUTPUT_FILE" ) ]] || fail 'путь -o должен указывать на обычный файл'
output_dir=$(dirname "$OUTPUT_FILE")
mkdir -p "$output_dir"
tmp=$(mktemp "$output_dir/.hy2.XXXXXX")
trap 'rm -f "$tmp"' EXIT
remote_script | run_remote | openssl x509 -outform PEM -out "$tmp"

# link создаёт ровно указанный файл атомарно и никогда не заменяет старый PEM.
if ! link "$tmp" "$OUTPUT_FILE" 2>/dev/null; then
  [[ -f "$OUTPUT_FILE" && ! -L "$OUTPUT_FILE" ]] || fail "не удалось создать $OUTPUT_FILE"
  cmp -s "$tmp" "$OUTPUT_FILE" || fail "локальный сертификат отличается: $OUTPUT_FILE"
fi
printf 'Публичный сертификат: %s\n' "$OUTPUT_FILE"
