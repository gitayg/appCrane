#!/usr/bin/env bash
# Run by .github/workflows/install.yml after `install.sh --trial` on a clean
# machine: the address answers over HTTPS, the printed link sets a password and
# works once, the demo app builds and knows who is asking, and `crane domain`
# moves the server. Changes the machine it runs on: never run it on a real one.
set -euo pipefail
[[ "${CI:-}" == true ]] || { echo "For CI machines only"; exit 1; }
log="$1"
env_of() { sed -n "s/^$1=//p" .env | tail -1; }
say() { printf '\n== %s\n' "$*"; }

domain="$(env_of CRANE_DOMAIN)"
say "address $domain (CRANE_TLS=$(env_of CRANE_TLS))"
[[ "$domain" =~ ^[0-9]+-[0-9]+-[0-9]+-[0-9]+\.sslip\.io$ ]]
[[ "$(getent ahostsv4 "$domain" | awk 'NR==1{print $1}')" == "$(tr - . <<<"${domain%.sslip.io}")" ]] || echo "WARNING: $domain does not resolve from here"
get() { local host="$1" path="$2"; shift 2; curl -ksS --retry 10 --retry-all-errors --retry-delay 3 --resolve "$host:443:127.0.0.1" "$@" "https://$host$path"; }
get "$domain" /api/info -f | jq -e '.status == "ready"'

say "sign-in link"
token="$(sed -n 's#.*https://'"$domain"'/login\#setup=\([A-Za-z0-9_-]*\).*#\1#p' "$log" | tail -1)"
[[ ${#token} == 43 ]]
post() { local path="$1" body="$2"; shift 2; curl -ksS --resolve "$domain:443:127.0.0.1" -H 'content-type: application/json' -d "$body" "$@" "https://$domain$path"; }
post /api/setup/link/check "{\"token\":\"$token\"}" | jq -e '.email == "admin@example.com"'
password="$(openssl rand -hex 12)"
post /api/setup/link "{\"token\":\"$token\",\"password\":\"$password\"}" | jq -e '.email == "admin@example.com"'
[[ "$(post /api/setup/link "{\"token\":\"$token\",\"password\":\"$password\"}" -o /dev/null -w '%{http_code}')" == 410 ]]
# The password works: what is left is two-factor sign-in, which a new admin sets up.
post /api/identity/login "{\"login\":\"admin@example.com\",\"password\":\"$password\"}" | jq -e '.error.code == "MFA_ENROLL_REQUIRED"'

say "demo app"
key="$(jq -r .api_key ~/.cloudcrane/config.json)"
post /api/setup/demo-app '{}' -H "x-api-key: $key" | jq .
state=""
for _ in $(seq 60); do
  state="$(get "$domain" /api/setup/status -H "x-api-key: $key" | jq -r '.demo.status')"
  [[ "$state" == live || "$state" == failed ]] && break
  sleep 3
done
if [[ "$state" != live ]]; then
  node -e 'console.log(require("better-sqlite3")("data/deployhub.db",{readonly:true}).prepare("SELECT log FROM deployments ORDER BY id DESC LIMIT 1").get()?.log)' || true
  echo "demo app: $state"; exit 1
fi
[[ "$(get "$domain" /equipment-requests-sandbox/api/requests -o /dev/null -w '%{http_code}')" =~ ^(302|401)$ ]] || { echo "the demo app answered someone who is not signed in"; exit 1; }
session="$(node -e '
  const c = require("crypto"), t = c.randomBytes(32).toString("hex");
  require("better-sqlite3")("data/deployhub.db").prepare("INSERT INTO identity_sessions (user_id, token_hash, expires_at) SELECT id, ?, datetime(\x27now\x27, \x27+1 hour\x27) FROM users WHERE email = \x27admin@example.com\x27").run(c.createHash("sha256").update(t).digest("hex"));
  process.stdout.write(t);')"
get "$domain" /equipment-requests-sandbox/api/requests -H "cookie: cc_token=$session" | jq -e '.me.canDecide == true and (.requests | length) == 3'

say "crane domain"
if crane domain crane.example.test; then echo "moved to a domain that does not point here"; exit 1; fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=crane.example.test -addext subjectAltName=DNS:crane.example.test -keyout key.tmp -out cert.tmp 2>/dev/null
sudo install -o root -g caddy -m 644 cert.tmp /etc/ssl/crane-test.pem
sudo install -o root -g caddy -m 644 key.tmp /etc/ssl/crane-test.key
crane domain crane.example.test --force --tls-cert /etc/ssl/crane-test.pem --tls-key /etc/ssl/crane-test.key
sleep 5
get crane.example.test /api/info -f | jq -e '.status == "ready"'
[[ "$(env_of CRANE_TLS)" == "" && "$(env_of SMTP_FROM)" == appcrane@crane.example.test ]]
say "all good"
