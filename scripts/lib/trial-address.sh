#!/usr/bin/env bash
# Sourced by install.sh for a trial without a domain. trial_address sets:
#   TRIAL_IP      this server's address
#   TRIAL_DOMAIN  <ip with dashes>.sslip.io, a public DNS name that resolves to it
#   TRIAL_TLS     "" (Caddy gets a public certificate) or "internal" (a private
#                 address no certificate authority can reach: Caddy signs one)
# The public address comes from the server itself: its network card, or the
# cloud's own metadata service where the card has only a private address (AWS,
# Google Cloud, Azure, Oracle). No outside "what is my IP" site is asked.

ta_valid_ip() {
  [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  local o; for o in "${BASH_REMATCH[@]:1}"; do (( 10#$o <= 255 )) || return 1; done
}

# RFC 1918, loopback, link-local, carrier NAT, multicast and reserved.
ta_public_ip() {
  ta_valid_ip "$1" || return 1
  local a b; IFS=. read -r a b _ _ <<<"$1"
  (( a == 0 || a == 10 || a == 127 || a >= 224 )) && return 1
  (( a == 100 && b >= 64 && b <= 127 )) && return 1
  (( a == 169 && b == 254 )) && return 1
  (( a == 172 && b >= 16 && b <= 31 )) && return 1
  (( a == 192 && b == 168 )) && return 1
  (( a == 198 && (b == 18 || b == 19) )) && return 1
  return 0
}

ta_card_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1
}

ta_get() { curl -fsS --noproxy '*' --connect-timeout 1 --max-time 2 "$@" 2>/dev/null || true; }

ta_cloud_ip() {
  local meta=http://169.254.169.254 token ip
  token="$(ta_get -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' "$meta/latest/api/token")"
  ip="$(ta_get ${token:+-H "X-aws-ec2-metadata-token: $token"} "$meta/latest/meta-data/public-ipv4")"
  ta_public_ip "$ip" && { echo "$ip"; return; }
  ip="$(ta_get -H 'Metadata-Flavor: Google' "$meta/computeMetadata/v1/instance/network-interfaces/0/access-configs/0/external-ip")"
  ta_public_ip "$ip" && { echo "$ip"; return; }
  ip="$(ta_get -H 'Metadata: true' "$meta/metadata/instance/network/interface/0/ipv4/ipAddress/0/publicIpAddress?api-version=2021-02-01&format=text")"
  ta_public_ip "$ip" && { echo "$ip"; return; }
  return 0
}

trial_address() {
  TRIAL_IP="${CRANE_TRIAL_IP:-}"
  if [[ -n "$TRIAL_IP" ]]; then
    ta_valid_ip "$TRIAL_IP" || { echo "CRANE_TRIAL_IP '$TRIAL_IP' is not an IPv4 address" >&2; return 1; }
  else
    TRIAL_IP="$(ta_card_ip)"
    if ! ta_public_ip "$TRIAL_IP"; then
      local cloud; cloud="$(ta_cloud_ip)"
      [[ -n "$cloud" ]] && TRIAL_IP="$cloud"
    fi
    ta_valid_ip "$TRIAL_IP" || { echo "Could not find this server's IPv4 address. Set it: CRANE_TRIAL_IP=203.0.113.7" >&2; return 1; }
  fi
  TRIAL_DOMAIN="${TRIAL_IP//./-}.sslip.io"
  if ta_public_ip "$TRIAL_IP"; then TRIAL_TLS=""; else TRIAL_TLS="internal"; fi
}
