#!/usr/bin/env bash
# Starts, seeds and destroys a throwaway mailcow for tests. See README.md.
set -euo pipefail
unset DOCKER_HOST DOCKER_CONTEXT

PROJECT=mcptest
MAILCOW_REPO=https://github.com/mailcow/mailcow-dockerized
MAILCOW_COMMIT=2dbcac6c142f57ee4f2e1ebb7f8fade0b1900be4 # release 2026-12a
MAIL_HOST=mail.mcptest.example
MAIL_DOMAIN=mcptest.example
NET=10.249.77
INNER=10.249.87 # between the add-on and its gate
BRIDGE=br-mcptest
SERVICES="dockerapi-stub dovecot-mailcow mysql-mailcow netfilter-mailcow nginx-mailcow php-fpm-mailcow postfix-mailcow rspamd-mailcow redis-mailcow unbound-mailcow"

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REQUESTED_DIR=${MCPTEST_DIR:-/var/tmp/mcptest}
DIR=$(realpath -m -- "$REQUESTED_DIR")
CHECKOUT=$DIR/mailcow
MARKER=$DIR/.mcptest-stack
CREDENTIALS=$DIR/credentials.env
SOGO=$DIR/sogo # exists while SOGo is part of the stack
LABEL=label=com.docker.compose.project=$PROJECT

log() { printf '[mcptest] %s\n' "$*"; }
die() { printf '[mcptest] ERROR: %s\n' "$*" >&2; exit 1; }

services() {
  if [ -e "$SOGO" ]; then echo "$SERVICES memcached-mailcow sogo-mailcow"; else echo "$SERVICES"; fi
}

# An empty environment, so that nothing exported in the caller's shell can
# override mailcow.conf or enable a compose profile. The subnet is for the add-on's file.
compose() {
  local sogo=no-sogo
  [ ! -e "$SOGO" ] || sogo=sogo
  env -i PATH="$PATH" HOME="$HOME" MCP_INNER_NETWORK="$INNER.0/24" docker compose -p "$PROJECT" \
    --project-directory "$CHECKOUT" -f "$CHECKOUT/docker-compose.yml" \
    -f "$HERE/docker-compose.override.yml" -f "$HERE/docker-compose.$sogo.yml" "$@"
}

# Decides whether a directory may be used. It only reads, and explains a refusal.
#   check_dir create DIR   DIR does not exist, so we can create it
#   check_dir ours DIR     DIR was created by this script, under this very path
check_dir() {
  local mode=$1 dir=$2 marker=$2/.mcptest-stack
  if [[ ! $dir =~ ^(/[A-Za-z0-9._-]+)+$ ]]; then
    echo "'$dir' is not an absolute path made of letters, digits, '.', '_' and '-'"
    return 1
  fi
  if [ "$(realpath -m -- "$dir")" != "$dir" ]; then
    echo "$dir contains a symbolic link or '..', use the real path"
    return 1
  fi
  if [ "$mode" = create ]; then
    [ -e "$dir" ] || return 0
    echo "$dir already exists and was not created by this script"
    return 1
  fi
  if [ ! -d "$dir" ]; then
    echo "$dir does not exist"
    return 1
  fi
  if [ ! -O "$dir" ] || [ -L "$marker" ] || [ ! -f "$marker" ] || [ "$(cat -- "$marker")" != "$dir" ]; then
    echo "$dir was not created by this script"
    return 1
  fi
}

# Existing containers must belong to this directory.
check_stack_dir() {
  local dirs other
  dirs=$(docker ps -a --filter "$LABEL" --format '{{.Label "com.docker.compose.project.working_dir"}}') ||
    die "cannot list containers"
  other=$(sort -u <<<"$dirs" | grep -vxF -e "$CHECKOUT" -e '' || true)
  [ -z "$other" ] || die "the running stack belongs to $(dirname "$other"), set MCPTEST_DIR to that"
}

# Every run of the integration tests holds this lock. Keeps it until the script ends.
take_lock() {
  exec {LOCK}>>"$DIR/lock"
  flock -n "$LOCK" || die "tests are running in this stack"
}

project_resources() {
  docker ps -aq --filter "$LABEL"
  docker volume ls -q --filter "$LABEL"
  docker network ls -q --filter "$LABEL"
}

random() { openssl rand -hex 16; }

check_resources() {
  local disk ram
  disk=$(df --output=avail -BG / | tail -1 | tr -dc 0-9)
  ram=$(awk '/MemAvailable/ {print int($2/1048576)}' /proc/meminfo)
  [ "$disk" -ge 40 ] || die "only ${disk} GB free on /, need 40"
  [ "$ram" -ge 8 ] || die "only ${ram} GB RAM available, need 8"
}

check_network_free() { # network, subnet
  docker network inspect "${PROJECT}_$1" >/dev/null 2>&1 && return 0
  python3 -I - "$2" <<'PY' || die "subnet $2 is already in use on this host"
import ipaddress, json, subprocess, sys
ours = ipaddress.ip_network(sys.argv[1])
routes = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "show", "table", "all"]))
used = [r["dst"] for r in routes if r["dst"] != "default"]
sys.exit(any(ours.overlaps(ipaddress.ip_network(dst, strict=False)) for dst in used))
PY
}

check_bridge_free() {
  docker network inspect "${PROJECT}_mailcow-network" >/dev/null 2>&1 && return 0
  ! ip link show "$BRIDGE" >/dev/null 2>&1 || die "interface $BRIDGE exists but is not ours"
}

# All settings that a service may have. What is not here could give access to the host or to other
# containers, so look at a new one first. Some have a check of their value below.
MAILCOW_SETTINGS="cap_add cap_drop command depends_on dns entrypoint environment hostname image labels mem_limit networks read_only restart security_opt stop_grace_period sysctls tty ulimits volumes"
OUR_SETTINGS="cap_drop command depends_on dns entrypoint environment image logging mem_limit networks pids_limit pull_policy read_only restart security_opt stop_grace_period tmpfs volumes"
GATE_SETTINGS="cap_drop command dns entrypoint environment healthcheck image logging mem_limit networks pids_limit pull_policy read_only restart security_opt stop_grace_period sysctls tmpfs"

# Succeeds if a merged configuration, given on stdin, is isolated from the host.
stack_is_safe() {
  jq -e --arg services "$(services)" --arg net "$NET.0/24" --arg bridge "$BRIDGE" --arg project "$PROJECT" \
    --arg checkout "$CHECKOUT/" --arg settings "$MAILCOW_SETTINGS" '
    def must(cond; msg): if cond then . else error(msg) end;
    must(.name == $project; "wrong project name")
    | must((.services | keys | sort) == ($services | split(" ") | sort); "unexpected set of services")
    | must([.services[] | select(.privileged)] == []; "privileged container")
    | must([.services[] | select(.network_mode or .pid or .ipc or .devices)] == []; "host namespace or device")
    | must([.services[].ports[]?] == []; "published port")
    | must([.services[].cap_add[]?] - ["NET_BIND_SERVICE"] == []; "extra capability")
    | must([.services[].volumes[]? | select(.type != "volume" and .type != "bind")] == []; "unknown mount type")
    | must([.services[].volumes[]? | select(.type == "bind") | .source | select(
          (startswith($checkout) | not) or contains("/../") or endswith("/.."))] == [];
        "bind mount from outside the checkout")
    | must([.volumes[]? | select(.driver_opts)] == []; "volume with driver options")
    | must([.services[].networks | keys[]] | unique == ["mailcow-network"]; "other network")
    | must(.services["netfilter-mailcow"].image | startswith("python:"); "real netfilter image")
    | must((.networks | keys) == ["mailcow-network"]; "extra network")
    | ([keys[] | select(startswith("x-") | not)] - ["name", "networks", "services", "volumes"]) as $more
    | must($more == []; "unexpected part: \($more | join(" "))")
    | ([.services[] | keys[]] - ($settings | split(" "))) as $more
    | must($more == []; "unexpected setting: \($more | join(" "))")
    | must([.services[].security_opt[]?] - ["no-new-privileges:true"] == []; "unexpected security_opt")
    | must([(.volumes, .networks)[] | select(.external)] == []; "external volume or network")
    | must([.volumes | to_entries[] | select(.value.name != "\($project)_\(.key)")] == [];
        "not a volume of this project")
    | must([.volumes[] | keys[]] - ["name"] == []; "volume with a driver or another setting")
    | .networks["mailcow-network"]
    | must(.name == "\($project)_mailcow-network"; "not a network of this project")
    | must((.driver // "bridge") == "bridge"; "network with another driver")
    | must((keys - ["name", "driver", "driver_opts", "ipam", "internal", "enable_ipv6"]) == []
        and (.ipam | keys) == ["config"]; "unexpected setting of a network")
    | must(.internal == true; "network is not internal")
    | must((.enable_ipv6 // false) == false; "IPv6 is on")
    | must(.driver_opts == {"com.docker.network.bridge.name": $bridge}; "wrong bridge name")
    | must([.ipam.config[].subnet] == [$net]; "wrong subnet")
  ' >/dev/null
}

# The same with the add-on. Checks its services, their mounts and their network here. Everything
# else must be as without them.
addon_is_safe() { # kind: gate or 0.3.0
  local config
  config=$(cat)
  jq -e --arg kind "$1" --arg inner "$INNER.0/24" --arg ca "$DIR/ca.pem" --arg project "$PROJECT" \
    --arg settings "$OUR_SETTINGS" --arg gate_settings "$GATE_SETTINGS" '
    def must(cond; msg): if cond then . else error(msg) end;
    ($kind == "gate") as $gate
    | [.services["mailcow-mcp", "mailcow-mcp-gate"] | values] as $ours
    | must(($ours | length) == (if $gate then 2 else 1 end); "unexpected services")
    | must([$ours[] | select(.privileged or .network_mode or .pid or .ipc or .devices)] == []; "host access")
    | must([$ours[] | .ports[]?, .cap_add[]?] == []; "published port or capability")
    | must([$ours[].volumes[]? | select(
          (.type == "volume" and (.source == "mailcow-mcp-data" or .source == "mailcow-mcp-secret")
            or .type == "bind" and .source == $ca and .read_only == true
              and ((.bind // {}) | keys) - ["create_host_path"] == []) | not)] == []; "unknown mount")
    | must([$ours[].security_opt[]?] - ["no-new-privileges:true"] == []; "unexpected security_opt")
    | must([$ours[].logging.driver] - ["json-file"] == []; "unexpected logging")
    | must([$ours[].sysctls | values] - [{"net.ipv4.ip_forward": "0"}] == []; "unexpected sysctls")
    | ((.services["mailcow-mcp"] // {} | keys) - ($settings | split(" "))
        + ((.services["mailcow-mcp-gate"] // {} | keys) - ($gate_settings | split(" ")))) as $more
    | must($more == []; "unexpected setting: \($more | join(" "))")
    | must([$ours[].networks[] | values | keys[]] - ["aliases", "ipv4_address"] == []; "unexpected network setting")
    | if $gate then
        must((.services["mailcow-mcp"].networks | keys) == ["mailcow-mcp-inner"]; "the add-on is not isolated")
        | must((.services["mailcow-mcp-gate"].networks | keys) == ["mailcow-mcp-inner", "mailcow-network"];
            "unexpected network of the gate")
        | .networks["mailcow-mcp-inner"]
        | must((.external // false) == false; "external network")
        | must(.name == "\($project)_mailcow-mcp-inner"; "not a network of this project")
        | must((.driver // "bridge") == "bridge"; "network with another driver")
        | must(.internal == true; "inner network is not internal")
        | must((.enable_ipv6 // false) == false; "IPv6 is on")
        | must(.driver_opts == {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"}; "not isolated")
        | must([.ipam.config[]?.subnet] == [$inner]; "wrong inner subnet")
        | must((keys - ["name", "driver", "driver_opts", "ipam", "internal", "enable_ipv6"]) == []
            and (.ipam | keys) == ["config"]; "unexpected setting of a network")
      else must(.networks | has("mailcow-mcp-inner") | not; "extra network") end
  ' <<<"$config" >/dev/null &&
    jq 'del(.services["mailcow-mcp", "mailcow-mcp-gate"], .networks["mailcow-mcp-inner"])' <<<"$config" |
    stack_is_safe
}

# Refuses to start unless the merged configuration is isolated from the host.
check_config() {
  local config form
  # Compose puts the content of an env_file into "environment". Only the second form names the file.
  for form in "" --no-env-resolution; do
    config=$(compose config --format json $form) || die "Compose cannot read the configuration"
    stack_is_safe <<<"$config" || die "merged compose configuration is not safe, refusing to start"
  done
}

# Calls Compose with the add-on's files, but only if the result has passed the check. What would
# change the configuration after that is refused, too.
compose_addon() { # kind, -f file..., --, arguments for Compose
  local kind=$1 files=() config form names off argument
  shift
  [ "$kind" = gate ] || [ "$kind" = 0.3.0 ] || die "unknown kind of the add-on: '$kind'"
  while [ $# -ge 2 ] && [ "$1" = -f ]; do
    files+=(-f "$2")
    shift 2
  done
  if [ $# -lt 2 ] || [ "$1" != -- ]; then die "usage: compose_addon KIND -f FILE... -- ARGUMENTS"; fi
  shift
  # No options before the subcommand: they could name other files or turn on a profile. Compose
  # knows them only there. And no "run", "cp" or "scale", which go beyond the configuration, or
  # "config", which can write files.
  case $1 in
    create | down | exec | images | kill | logs | pause | port | ps | pull | restart | rm | start | stop | top | unpause | up) ;;
    *) die "'$1' could change what was checked" ;;
  esac
  for form in "" --no-env-resolution; do # as in check_config
    config=$(compose "${files[@]}" config --format json $form) || die "Compose cannot read the configuration"
    addon_is_safe "$kind" <<<"$config" || die "the configuration with the add-on is not safe, refusing to use it"
  done
  # A service whose profile is off is not in there, but starts if it is named.
  names=$(compose "${files[@]}" --profile '*' config --services) || die "Compose cannot list the services"
  off=$(grep -vxFf <(jq -r '.services | keys[]' <<<"$config") <<<"$names" || true)
  for argument; do
    [[ $argument != --privileged* ]] || die "'$argument' gives rights that were not checked"
    # Images may belong to other projects, and the volumes are the test data.
    [[ $1 != down || $argument != @(--rmi|--volumes|-v)* ]] || die "'$argument' removes too much"
    # Also --attach=NAME and --scale NAME=NUMBER
    ! grep -qxF -e "$argument" -e "${argument%%=*}" -e "${argument#*=}" <<<"$off" ||
      die "'$argument' names a service that was not checked"
  done
  compose "${files[@]}" "$@"
}

fetch_mailcow() {
  if [ "$(git -C "$CHECKOUT" rev-parse HEAD 2>/dev/null)" = "$MAILCOW_COMMIT" ]; then return; fi
  log "fetching mailcow $MAILCOW_COMMIT"
  git init -q "$CHECKOUT"
  git -C "$CHECKOUT" fetch -q --depth 1 "$MAILCOW_REPO" "$MAILCOW_COMMIT"
  git -C "$CHECKOUT" -c advice.detachedHead=false checkout -q "$MAILCOW_COMMIT"
}

# Everything mailcow's generate_config.sh would create, without its host changes.
write_config() {
  [ ! -e "$DIR/configured" ] || return 0
  log "writing configuration"
  cat >"$CHECKOUT/mailcow.conf" <<CONF
COMPOSE_PROJECT_NAME=$PROJECT
MAILCOW_HOSTNAME=$MAIL_HOST
MAILCOW_PASS_SCHEME=BLF-CRYPT
DBNAME=mailcow
DBUSER=mailcow
DBPASS=$(random)
DBROOT=$(random)
REDISPASS=$(random)
API_KEY=$(random)
API_ALLOW_FROM=$NET.0/24
SOGO_URL_ENCRYPTION_KEY=$(random | cut -c1-16)
HTTP_PORT=80
HTTPS_PORT=443
HTTP_REDIRECT=y
TZ=UTC
LOG_LINES=9999
MAILDIR_SUB=Maildir
IPV4_NETWORK=$NET
ENABLE_IPV6=false
SKIP_FTS=y
SKIP_LETS_ENCRYPT=y
SKIP_CLAMD=y
SKIP_OLEFY=y
SKIP_SOGO=y
SKIP_UNBOUND_HEALTHCHECK=y
USE_WATCHDOG=n
ADDITIONAL_SAN=
CONF
  chmod 600 "$CHECKOUT/mailcow.conf"
  [ -L "$CHECKOUT/.env" ] || ln -s mailcow.conf "$CHECKOUT/.env"

  cat >"$CHECKOUT/data/web/inc/app_info.inc.php" <<PHP
<?php
  \$MAILCOW_GIT_VERSION="2026-12a";
  \$MAILCOW_LAST_GIT_VERSION="";
  \$MAILCOW_GIT_OWNER="mailcow";
  \$MAILCOW_GIT_REPO="mailcow-dockerized";
  \$MAILCOW_GIT_URL="$MAILCOW_REPO";
  \$MAILCOW_GIT_COMMIT="$MAILCOW_COMMIT";
  \$MAILCOW_GIT_COMMIT_DATE="";
  \$MAILCOW_BRANCH="master";
  \$MAILCOW_UPDATEDAT=$(date +%s);
?>
PHP

  # Offline DNS. mailcow.email must resolve or postfix and dovecot wait for it.
  cat >"$CHECKOUT/data/conf/unbound/unbound.conf" <<CONF
server:
  interface: 0.0.0.0
  access-control: $NET.0/24 allow
  do-ip6: no
  do-daemonize: no
  logfile: /dev/console
  directory: "/etc/unbound"
  username: unbound
  local-zone: "." static
  local-data: "$MAIL_DOMAIN. IN MX 10 $MAIL_HOST."
  local-data: "$MAIL_DOMAIN. IN A $NET.253"
  local-data: "$MAIL_HOST. IN A $NET.253"
  local-data: "mailcow.email. IN A 192.0.2.1"
CONF

  # Second barrier behind the internal network: discard every recipient outside
  # the test domain. The "@" keeps the pattern off postfix's "*" lookup.
  cat >"$CHECKOUT/data/conf/postfix/custom_transport.pcre" <<CONF
/^(?!.*@(mcptest\\.example|localhost|localhost\\.localdomain)\$).*@.*\$/ discard:mcptest-no-outbound-mail
CONF
  echo 'clamav { enabled = false; }' >"$CHECKOUT/data/conf/rspamd/override.d/antivirus.conf"
  echo '# Placeholder' >"$CHECKOUT/data/conf/rspamd/override.d/worker-controller-password.inc"
  touch "$DIR/configured"
}

write_certificates() {
  local ssl=$CHECKOUT/data/assets/ssl
  [ ! -e "$ssl/cert.pem" ] || return 0
  log "creating test CA and certificate"
  mkdir -p "$ssl"
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj "/CN=mcptest CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout "$DIR/ca-key.pem" -out "$DIR/ca.pem" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$MAIL_HOST" \
    -keyout "$ssl/key.pem" -out "$DIR/server.csr" 2>/dev/null
  openssl x509 -req -in "$DIR/server.csr" -CA "$DIR/ca.pem" -CAkey "$DIR/ca-key.pem" \
    -CAcreateserial -days 365 -out "$DIR/server.pem" -extfile <(printf '%s\n' \
      "subjectAltName=DNS:$MAIL_HOST" "basicConstraints=critical,CA:FALSE" \
      "keyUsage=critical,digitalSignature,keyEncipherment" "extendedKeyUsage=serverAuth" \
      "authorityKeyIdentifier=keyid" "subjectKeyIdentifier=hash") 2>/dev/null
  cp "$CHECKOUT/data/assets/ssl-example/dhparams.pem" "$ssl/dhparams.pem"
  cat "$DIR/server.pem" "$DIR/ca.pem" >"$ssl/cert.pem"
}

nginx_ip() {
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${PROJECT}-nginx-mailcow-1"
}

http() { # path, further curl arguments
  local path=$1
  shift
  curl -sS --noproxy '*' --max-time 60 --cacert "$DIR/ca.pem" \
    --resolve "$MAIL_HOST:443:$(nginx_ip)" "https://$MAIL_HOST$path" "$@"
}

ready() {
  local banner
  banner=$(timeout 5 bash -c "exec 3<>/dev/tcp/$NET.253/587 && head -1 <&3" 2>/dev/null) || return 1
  [[ $banner == 220* ]] || return 1
  banner=$(timeout 5 bash -c "exec 3<>/dev/tcp/$NET.250/143 && head -1 <&3" 2>/dev/null) || return 1
  [[ $banner == *OK* ]] || return 1
  docker exec "${PROJECT}-postfix-mailcow-1" bash -c 'exec 3<>/dev/tcp/rspamd/9900' 2>/dev/null || return 1
  http / -o /dev/null -f 2>/dev/null
}

cmd_up() {
  for tool in docker git jq openssl curl python3 flock; do
    command -v "$tool" >/dev/null || die "$tool is missing"
  done
  local reason
  check_stack_dir
  if ! reason=$(check_dir ours "$REQUESTED_DIR"); then
    if [ -e "$MARKER" ]; then die "$reason"; fi
    reason=$(check_dir create "$REQUESTED_DIR") || die "$reason"
    [ -z "$(project_resources)" ] ||
      die "the directory of the existing stack is gone; remove the stack by hand, see README.md"
  fi
  [ ! -e "$DIR" ] || take_lock
  check_resources
  check_bridge_free
  check_network_free mailcow-network "$NET.0/24"
  check_network_free mailcow-mcp-inner "$INNER.0/24"
  if [ ! -e "$DIR" ]; then
    mkdir -m 700 -- "$DIR" # fails if someone else was faster
    printf '%s\n' "$DIR" >"$MARKER"
    take_lock
  fi
  umask 022
  fetch_mailcow
  write_config
  write_certificates
  check_config
  log "pulling images"
  compose pull -q
  check_resources
  log "starting"
  compose up -d
  log "waiting until mail and web answer (several minutes on first start)"
  local deadline=$((SECONDS + 900))
  until ready; do
    [ "$SECONDS" -lt "$deadline" ] || die "not ready after 15 minutes, see: docker ps -a --filter $LABEL"
    sleep 5
  done
  log "ready: https://$MAIL_HOST at $(nginx_ip), IMAP/Sieve $NET.250, SMTP $NET.253, CA $DIR/ca.pem"
}

cmd_down() {
  local ids images reason
  reason=$(check_dir ours "$REQUESTED_DIR") || die "$reason"
  check_stack_dir
  take_lock
  # By label, so it also works when the checkout is incomplete.
  images=$(docker ps -a --filter "$LABEL" --format '{{.Image}}' | sort -u)
  mapfile -t ids < <(docker ps -aq --filter "$LABEL")
  [ ${#ids[@]} -eq 0 ] || docker rm -fv "${ids[@]}" >/dev/null
  mapfile -t ids < <(docker volume ls -q --filter "$LABEL")
  [ ${#ids[@]} -eq 0 ] || docker volume rm "${ids[@]}" >/dev/null
  mapfile -t ids < <(docker network ls -q --filter "$LABEL")
  [ ${#ids[@]} -eq 0 ] || docker network rm "${ids[@]}" >/dev/null
  rm -rf --one-file-system -- "$DIR"
  log "removed containers, volumes, networks and $DIR"
  [ -z "$images" ] || { log "images left in place:"; printf '%s\n' "$images"; }
}

cmd_status() {
  docker ps -a --filter "$LABEL" --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}'
  if [ -e "$CHECKOUT/mailcow.conf" ] && ready; then log "ready"; else log "not ready"; fi
}

cmd_sogo() { # on or off. The address books are in MySQL and stay.
  local reason skip
  case ${1:-} in on) skip=n ;; off) skip=y ;; *) die "usage: $0 sogo on|off" ;; esac
  reason=$(check_dir ours "$REQUESTED_DIR") || die "$reason"
  check_stack_dir
  exec 9>>"$DIR/lock"
  flock -n 9 || die "a test is running"
  if [ "$1" = on ]; then
    check_resources
    touch "$SOGO"
  else
    if [ -e "$SOGO" ]; then compose rm -sf sogo-mailcow memcached-mailcow; fi
    rm -f "$SOGO"
  fi
  sed -i "s/^SKIP_SOGO=.*/SKIP_SOGO=$skip/" "$CHECKOUT/mailcow.conf"
  check_config
  compose up -d
  local deadline=$((SECONDS + 300))
  until ready && { [ "$1" = off ] || curl -so /dev/null -m 5 "http://$NET.248:20000/SOGo/"; }; do
    [ "$SECONDS" -lt "$deadline" ] || die "not ready after 5 minutes"
    sleep 3
  done
  log "SOGo is $1"
}

# Full-text search (mailcow's default for new installations) is off in the test stack. The tests of
# searching and of bulk changes are run with it and without.
cmd_fts() { # on or off
  local reason skip
  case ${1:-} in on) skip=n ;; off) skip=y ;; *) die "usage: $0 fts on|off" ;; esac
  reason=$(check_dir ours "$REQUESTED_DIR") || die "$reason"
  check_stack_dir
  exec 9>>"$DIR/lock"
  flock -n 9 || die "a test is running"
  [ "$1" = off ] || check_resources
  sed -i "s/^SKIP_FTS=.*/SKIP_FTS=$skip/" "$CHECKOUT/mailcow.conf"
  check_config
  compose up -d
  local deadline=$((SECONDS + 300))
  until ready; do
    [ "$SECONDS" -lt "$deadline" ] || die "not ready after 5 minutes"
    sleep 3
  done
  log "full-text search is $1"
}

# Calls the mailcow API and fails unless every returned message is a success.
api() { # path [json]
  local body args=(-H "@$DIR/api-header")
  if [ $# -gt 1 ]; then
    body=$(http "$1" "${args[@]}" -H 'Content-Type: application/json' --data-binary @- <<<"$2")
    jq -e 'type == "array" and length > 0 and all(.[]; .type == "success")' <<<"$body" >/dev/null ||
      die "API $1 failed: $(jq -c '[.[]? | {type, msg}]' <<<"$body" 2>/dev/null)"
  else
    http "$1" "${args[@]}"
  fi
}

has() { # path, jq filter
  api "$1" | jq -e "$2" >/dev/null 2>&1
}

add_mailbox() { # local part, password, sieve access
  has "/api/v1/get/mailbox/$1@$MAIL_DOMAIN" '.username' && return 0
  api /api/v1/add/mailbox "$(jq -n --arg user "$1" --arg domain "$MAIL_DOMAIN" --arg pw "$2" --arg sieve "$3" '
    {local_part: $user, domain: $domain, name: $user, password: $pw, password2: $pw,
     quota: 1024, active: 1, force_pw_update: 0, sieve_access: $sieve}')"
  log "created $1@$MAIL_DOMAIN"
}

add_app_password() { # local part, name, password, protocols as JSON
  has "/api/v1/get/app-passwd/all/$1@$MAIL_DOMAIN" "any(.[]; .name == \"$2\")" && return 0
  api /api/v1/add/app-passwd "$(jq -n --arg user "$1@$MAIL_DOMAIN" --arg name "$2" --arg pw "$3" --argjson protocols "$4" '
    {username: $user, app_name: $name, app_passwd: $pw, app_passwd2: $pw, active: 1, protocols: $protocols}')"
  log "created app password $2 for $1@$MAIL_DOMAIN"
}

cmd_seed() {
  local reason
  reason=$(check_dir ours "$REQUESTED_DIR") || die "$reason"
  check_stack_dir
  if ! ready; then die "the stack is not ready, run: $0 up"; fi
  (
    umask 077
    sed -n 's/^API_KEY=/X-API-Key: /p' "$CHECKOUT/mailcow.conf" >"$DIR/api-header"
    # What is there stays: an older stack may lack only some of them.
    [ ! -e "$CREDENTIALS" ] || cp -- "$CREDENTIALS" "$CREDENTIALS.new"
    for name in ALICE_MAIN ALICE_NARROW ALICE_IMAPONLY ALICE_BROAD ALICE_SIEVE ALICE_DAV ALICE_SIEVE_DAV \
      BOB_MAIN BOB_NARROW BOB_DAV; do
      grep -qs "^$name=" "$CREDENTIALS.new" || echo "$name=$(random)" >>"$CREDENTIALS.new"
    done
    mv "$CREDENTIALS.new" "$CREDENTIALS"
  )
  # shellcheck source=/dev/null
  . "$CREDENTIALS"

  if ! has "/api/v1/get/domain/$MAIL_DOMAIN" '.domain_name'; then
    api /api/v1/add/domain "$(jq -n --arg domain "$MAIL_DOMAIN" '
      {domain: $domain, description: "mailcow-mcp test", aliases: 50, mailboxes: 10,
       defquota: 1024, maxquota: 2048, quota: 10240, active: 1}')"
    log "created domain $MAIL_DOMAIN"
  fi
  add_mailbox alice "$ALICE_MAIN" 1
  add_mailbox bob "$BOB_MAIN" 0
  if ! has /api/v1/get/alias/all "any(.[]; .address == \"alice-alias@$MAIL_DOMAIN\")"; then
    api /api/v1/add/alias "$(jq -n --arg domain "$MAIL_DOMAIN" '
      {address: "alice-alias@\($domain)", goto: "alice@\($domain)", active: 1, sender_allowed: 1}')"
    log "created alias alice-alias@$MAIL_DOMAIN"
  fi
  add_app_password alice narrow "$ALICE_NARROW" '["imap_access","smtp_access"]'
  add_app_password alice imaponly "$ALICE_IMAPONLY" '["imap_access"]'
  add_app_password alice broad "$ALICE_BROAD" \
    '["imap_access","smtp_access","pop3_access","sieve_access","dav_access","eas_access"]'
  add_app_password alice sieve "$ALICE_SIEVE" '["imap_access","smtp_access","sieve_access"]'
  add_app_password alice dav "$ALICE_DAV" '["imap_access","smtp_access","dav_access"]'
  add_app_password alice sievedav "$ALICE_SIEVE_DAV" \
    '["imap_access","smtp_access","sieve_access","dav_access"]'
  add_app_password bob narrow "$BOB_NARROW" '["imap_access","smtp_access"]'
  add_app_password bob dav "$BOB_DAV" '["imap_access","smtp_access","dav_access"]'
  log "seeded, passwords are in $CREDENTIALS"
}

# Sourcing the file only defines the functions, for tests.
[ "${BASH_SOURCE[0]}" = "$0" ] || return 0

case ${1:-} in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
  seed) cmd_seed ;;
  sogo) cmd_sogo "${2:-}" ;;
  fts) cmd_fts "${2:-}" ;;
  *)
    echo "usage: $0 up|down|status|seed|sogo on|off|fts on|off" >&2
    exit 2
    ;;
esac
