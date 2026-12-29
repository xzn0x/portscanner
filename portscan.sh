#!/usr/bin/env bash

set -euo pipefail

readonly VERSION="1.0.0"
readonly PROG_NAME="${0##*/}"

readonly -a TOP_PORTS=(
  80 23 443 21 22 25 3389 110 445 139
  143 53 135 3306 8080 1723 111 995 993 5900
  1025 587 8888 199 1720 465 548 113 81 6001
  10000 514 5060 179 1026 2000 8443 8000 32768 554
  26 1433 49152 2001 515 8008 49154 1027 5666 646
  5000 5631 631 49153 8081 2049 88 79 5800 106
  2121 1110 49155 6000 513 990 5357 427 49156 543
  544 5101 144 7 389 8009 3128 444 9999 5009
  7070 5190 3000 5432 1900 3986 13 1029 9 5051
  6646 49157 1028 873 1755 2717 4899 9100 119 37
)

PORT_SPEC=""
PORT_SPEC_SET=0
TOP_N=""
TOP_N_SET=0
TIMEOUT="1"
CONCURRENCY=100
BANNER_GRAB=0
BANNER_TIMEOUT="1.2"
SHOW_STATES="open"
SHOW_OPEN=1
SHOW_CLOSED=0
SHOW_FILTERED=0
IP_VERSION=""
FORMAT="table"
OUTPUT_FILE=""
QUIET=0
OPT_NO_COLOR=0
TARGETS_FILE=""
declare -a RAW_TARGETS=()

TMP_DIR=""
declare -A SERVICES=()
declare -a PORTS=()
declare -a EXPANDED_TARGETS=()
INTERRUPTED=0

C_RESET="" C_BOLD="" C_DIM="" C_GREEN="" C_RED="" C_YELLOW="" C_CYAN=""

setup_colors() {
  if [[ "$OPT_NO_COLOR" -eq 0 && -z "${NO_COLOR:-}" && -t 1 && "$FORMAT" == "table" && "$QUIET" -eq 0 ]]; then
    C_RESET=$'\033[0m'
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
    C_GREEN=$'\033[32m'
    C_RED=$'\033[31m'
    C_YELLOW=$'\033[33m'
    C_CYAN=$'\033[36m'
  fi
}

cleanup() {
  local rc=$?
  local pids=""
  pids="$(jobs -pr 2>/dev/null || true)"
  if [[ -n "$pids" ]]; then
    local pid
    for pid in $pids; do
      if command -v pkill >/dev/null 2>&1; then
        pkill -TERM -P "$pid" 2>/dev/null || true
      fi
      kill -TERM "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
  fi
  if [[ -n "$TMP_DIR" && -d "$TMP_DIR" ]]; then
    rm -rf -- "$TMP_DIR"
  fi
  exit "$rc"
}

on_signal() {
  INTERRUPTED=1
  printf '\n%s: interrupted by signal, cleaning up...\n' "$PROG_NAME" >&2
  exit 130
}

trap cleanup EXIT
trap on_signal INT TERM

err() {
  printf '%s: error: %s\n' "$PROG_NAME" "$*" >&2
}

warn() {
  printf '%s: warning: %s\n' "$PROG_NAME" "$*" >&2
}

usage() {
  cat <<EOF
Usage: $PROG_NAME [OPTIONS] <target>...

Fast pure-Bash concurrent TCP port scanner using /dev/tcp.

Targets:
  <target>                  IPv4, IPv4 CIDR (e.g. 192.168.1.0/24),
                            IPv4 range (e.g. 192.168.1.1-50), IPv6, or hostname.
                            Multiple targets may be space- or comma-separated.
  -iL, --targets-file FILE  Read targets from FILE (one per line, # comments ok)

Port Selection:
  -p, --ports SPEC          Ports to scan: single (80), list (22,80,443),
                            range (1-1024), mixed (22,80,8000-8100), or
                            all (-p- / -p all). Default: top 100 common ports.
      --top-ports N         Scan top N common TCP ports (1-${#TOP_PORTS[@]})

Scan Options:
  -t, --timeout SEC         Connect timeout in seconds (decimals ok, default: $TIMEOUT)
  -j, --jobs N              Max concurrent probes (default: $CONCURRENCY)
  -b, --banner              Grab service banners on open ports
  -4                        Force IPv4 resolution for hostnames
  -6                        Force IPv6 resolution for hostnames

Output Options:
  -s, --show STATES         States to display: open (default), closed, filtered,
                            or all (comma-separated, e.g. open,filtered)
  -a, --all                 Shorthand for --show all
  -f, --format FMT          Output format: table (default), json, csv, grep
  -o, --output FILE         Also write formatted output to FILE
  -q, --quiet               Print only open ports (port, or host:port if multi-target)
      --no-color            Disable ANSI color output

General:
  -h, --help                Show this help and exit
  -V, --version             Show version and exit

Examples:
  $PROG_NAME localhost
  $PROG_NAME -p 22,80,443,8000-8100 -b 127.0.0.1
  $PROG_NAME -p- -j 200 -t 0.5 192.168.1.1
  $PROG_NAME -p 22,80 -f json -o scan.json 192.168.1.0/24
EOF
}

is_positive_int() {
  [[ "$1" =~ ^[0-9]+$ ]] && ((10#$1 >= 1))
}

is_valid_timeout() {
  [[ "$1" =~ ^[0-9]+([.][0-9]+)?$ ]] && awk -v t="$1" 'BEGIN { exit !(t > 0) }'
}

parse_show_states() {
  local spec="$1"
  SHOW_OPEN=0
  SHOW_CLOSED=0
  SHOW_FILTERED=0

  local IFS=','
  local -a parts=()
  read -r -a parts <<< "$spec"
  if ((${#parts[@]} == 0)); then
    err "empty --show specification"
    return 1
  fi

  local part
  for part in "${parts[@]}"; do
    case "${part,,}" in
      open) SHOW_OPEN=1 ;;
      closed) SHOW_CLOSED=1 ;;
      filtered) SHOW_FILTERED=1 ;;
      all)
        SHOW_OPEN=1
        SHOW_CLOSED=1
        SHOW_FILTERED=1
        ;;
      *)
        err "invalid port state in --show: '$part' (expected open, closed, filtered, or all)"
        return 1
        ;;
    esac
  done
}

load_services() {
  [[ -r /etc/services ]] || return 0
  local port svc
  while IFS=$'\t' read -r port svc; do
    if [[ -n "$port" && -n "$svc" && -z "${SERVICES[$port]+_}" ]]; then
      SERVICES["$port"]="$svc"
    fi
  done < <(
    awk '
      /^[[:space:]]*($|#)/ { next }
      {
        split($2, a, "/")
        if (tolower(a[2]) == "tcp" && a[1] ~ /^[0-9]+$/) {
          p = a[1] + 0
          if (p >= 1 && p <= 65535 && !seen[p]++) {
            printf "%d\t%s\n", p, $1
          }
        }
      }
    ' /etc/services
  )
}

is_valid_ipv4() {
  local ip="$1"
  [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
  local o
  for o in "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"; do
    ((10#$o >= 0 && 10#$o <= 255)) || return 1
  done
  return 0
}

ipv4_to_int() {
  local IFS='.'
  local -a o=()
  read -r -a o <<< "$1"
  printf '%u' "$(( (10#${o[0]} << 24) | (10#${o[1]} << 16) | (10#${o[2]} << 8) | 10#${o[3]} ))"
}

int_to_ipv4() {
  local n="$1"
  printf '%d.%d.%d.%d' \
    "$(((n >> 24) & 255))" \
    "$(((n >> 16) & 255))" \
    "$(((n >> 8) & 255))" \
    "$((n & 255))"
}

is_valid_ipv6() {
  local ip="$1"
  local addr="${ip%%%*}"
  [[ "$addr" == *:* ]] || return 1
  [[ "$addr" =~ ^[0-9a-fA-F:]+$ ]] || return 1
  [[ "$addr" != *:::* ]] || return 1
  local tmp="${addr//::/}"
  if (( (${#addr} - ${#tmp}) > 2 )); then
    return 1
  fi
  return 0
}

expand_single_target() {
  local raw="$1"
  if [[ "$raw" == \[*\] ]]; then
    raw="${raw#\[}"
    raw="${raw%\]}"
  fi
  if [[ -z "$raw" ]]; then
    err "empty target specified"
    return 1
  fi

  if [[ "$raw" == */* ]]; then
    if [[ "$IP_VERSION" == "6" ]]; then
      err "IPv4 CIDR '$raw' cannot be used with -6"
      return 1
    fi
    local base="${raw%/*}"
    local prefix="${raw#*/}"
    if ! is_valid_ipv4 "$base" || ! [[ "$prefix" =~ ^[0-9]+$ ]] || ((10#$prefix < 0 || 10#$prefix > 32)); then
      err "invalid IPv4 CIDR target: '$raw'"
      return 1
    fi
    prefix=$((10#$prefix))
    if ((prefix < 16)); then
      err "CIDR prefix /$prefix in '$raw' is too broad (minimum /16 supported)"
      return 1
    fi
    local ip_int mask net count i host_ip
    ip_int="$(ipv4_to_int "$base")"
    mask=$(( prefix == 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF ))
    net=$(( ip_int & mask ))
    count=$(( 1 << (32 - prefix) ))
    for ((i = 0; i < count; i++)); do
      host_ip="$(int_to_ipv4 $((net + i)))"
      EXPANDED_TARGETS+=("${host_ip}|${host_ip}|${host_ip}")
    done
    return 0
  fi

  if [[ "$raw" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.([0-9]{1,3})-([0-9]{1,3})$ ]]; then
    if [[ "$IP_VERSION" == "6" ]]; then
      err "IPv4 range '$raw' cannot be used with -6"
      return 1
    fi
    local prefix3="${BASH_REMATCH[1]}"
    local start_oct=$((10#${BASH_REMATCH[2]}))
    local end_oct=$((10#${BASH_REMATCH[3]}))
    if ! is_valid_ipv4 "${prefix3}.0" || ((start_oct > 255 || end_oct > 255 || start_oct > end_oct)); then
      err "invalid IPv4 range target: '$raw'"
      return 1
    fi
    local o
    for ((o = start_oct; o <= end_oct; o++)); do
      EXPANDED_TARGETS+=("${prefix3}.${o}|${prefix3}.${o}|${prefix3}.${o}")
    done
    return 0
  fi

  if is_valid_ipv4 "$raw"; then
    if [[ "$IP_VERSION" == "6" ]]; then
      err "IPv4 address '$raw' cannot be used with -6"
      return 1
    fi
    EXPANDED_TARGETS+=("${raw}|${raw}|${raw}")
    return 0
  fi

  if [[ "$raw" == *:* ]]; then
    if ! is_valid_ipv6 "$raw"; then
      err "invalid IPv6 address: '$raw'"
      return 1
    fi
    if [[ "$IP_VERSION" == "4" ]]; then
      err "IPv6 address '$raw' cannot be used with -4"
      return 1
    fi
    EXPANDED_TARGETS+=("${raw}|${raw}|${raw}")
    return 0
  fi

  if [[ ! "$raw" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    err "invalid target hostname or address: '$raw'"
    return 1
  fi

  local resolved_v4="" resolved_v6=""
  resolved_v4="$(getent ahostsv4 "$raw" 2>/dev/null | awk 'NR==1{print $1}' || true)"
  resolved_v6="$(getent ahostsv6 "$raw" 2>/dev/null | awk 'NR==1{print $1}' || true)"

  if [[ "$IP_VERSION" == "4" ]]; then
    if [[ -z "$resolved_v4" ]]; then
      err "cannot resolve IPv4 address for host: '$raw'"
      return 1
    fi
    EXPANDED_TARGETS+=("${raw}|${resolved_v4}|${resolved_v4}")
  elif [[ "$IP_VERSION" == "6" ]]; then
    if [[ -z "$resolved_v6" ]]; then
      err "cannot resolve IPv6 address for host: '$raw'"
      return 1
    fi
    EXPANDED_TARGETS+=("${raw}|${resolved_v6}|${resolved_v6}")
  else
    if [[ -z "$resolved_v4" && -z "$resolved_v6" ]]; then
      err "cannot resolve host: '$raw'"
      return 1
    fi
    if [[ "${raw,,}" == "localhost" && -n "$resolved_v4" && -n "$resolved_v6" ]]; then
      EXPANDED_TARGETS+=("${raw}|${raw}|${resolved_v4}, ${resolved_v6}")
    elif [[ -n "$resolved_v4" ]]; then
      EXPANDED_TARGETS+=("${raw}|${resolved_v4}|${resolved_v4}")
    else
      EXPANDED_TARGETS+=("${raw}|${resolved_v6}|${resolved_v6}")
    fi
  fi
  return 0
}

parse_targets() {
  local -a tokens=()
  local item part

  if [[ -n "$TARGETS_FILE" ]]; then
    if [[ ! -r "$TARGETS_FILE" ]]; then
      err "cannot read targets file: '$TARGETS_FILE'"
      return 1
    fi
    while IFS= read -r item || [[ -n "$item" ]]; do
      item="${item%%#*}"
      item="${item#"${item%%[![:space:]]*}"}"
      item="${item%"${item##*[![:space:]]}"}"
      [[ -z "$item" ]] && continue
      RAW_TARGETS+=("$item")
    done < "$TARGETS_FILE"
  fi

  if ((${#RAW_TARGETS[@]} == 0)); then
    err "no target specified (see --help)"
    return 1
  fi

  for item in "${RAW_TARGETS[@]}"; do
    local IFS=','
    read -r -a parts <<< "$item"
    for part in "${parts[@]}"; do
      part="${part#"${part%%[![:space:]]*}"}"
      part="${part%"${part##*[![:space:]]}"}"
      [[ -n "$part" ]] && tokens+=("$part")
    done
  done

  local rc=0
  for item in "${tokens[@]}"; do
    if ! expand_single_target "$item"; then
      rc=1
    fi
  done

  if ((${#EXPANDED_TARGETS[@]} == 0)); then
    return 1
  fi
  return "$rc"
}

parse_ports() {
  if ((PORT_SPEC_SET == 1 && TOP_N_SET == 1)); then
    err "cannot combine -p/--ports with --top-ports"
    return 1
  fi

  if ((TOP_N_SET == 1)); then
    if ! is_positive_int "$TOP_N" || ((10#$TOP_N > ${#TOP_PORTS[@]})); then
      err "--top-ports must be between 1 and ${#TOP_PORTS[@]}"
      return 1
    fi
    local -a subset=("${TOP_PORTS[@]:0:$((10#$TOP_N))}")
    mapfile -t PORTS < <(printf '%s\n' "${subset[@]}" | sort -nu)
    return 0
  fi

  if ((PORT_SPEC_SET == 0)); then
    mapfile -t PORTS < <(printf '%s\n' "${TOP_PORTS[@]}" | sort -nu)
    return 0
  fi

  local spec="$PORT_SPEC"
  if [[ "$spec" == "-" || "${spec,,}" == "all" ]]; then
    spec="1-65535"
  fi

  local expanded
  if ! expanded="$(
    awk -v spec="$spec" '
      BEGIN {
        if (spec == "") {
          print "empty port specification" > "/dev/stderr"
          exit 2
        }
        n = split(spec, tokens, ",")
        for (i = 1; i <= n; i++) {
          tok = tokens[i]
          if (tok == "") {
            printf "empty token in port specification: \"%s\"\n", spec > "/dev/stderr"
            exit 2
          }
          if (tok ~ /^[0-9]+$/) {
            p = tok + 0
            if (p < 1 || p > 65535) {
              printf "port out of range (1-65535): %s\n", tok > "/dev/stderr"
              exit 2
            }
            if (!seen[p]++) print p
          } else if (tok ~ /^[0-9]+-[0-9]+$/) {
            split(tok, r, "-")
            s = r[1] + 0
            e = r[2] + 0
            if (s < 1 || e > 65535 || s > e) {
              printf "invalid port range: %s\n", tok > "/dev/stderr"
              exit 2
            }
            for (p = s; p <= e; p++) {
              if (!seen[p]++) print p
            }
          } else {
            printf "invalid port specification token: \"%s\"\n", tok > "/dev/stderr"
            exit 2
          }
        }
      }
    ' | sort -n
  )"; then
    return 1
  fi

  mapfile -t PORTS <<< "$expanded"
  if ((${#PORTS[@]} == 0)); then
    err "no valid ports to scan"
    return 1
  fi
  return 0
}

grab_banner() {
  local host="$1"
  local port="$2"
  local banner=""
  banner="$(
    timeout "$BANNER_TIMEOUT" bash -c '
      host="$1"
      port="$2"
      exec 3<>"/dev/tcp/$host/$port" 2>/dev/null || exit 0
      line=""
      IFS= read -r -t 0.35 -u 3 line 2>/dev/null || true
      if [[ -z "$line" ]]; then
        host_hdr="$host"
        [[ "$host_hdr" == *:* ]] && host_hdr="[$host_hdr]"
        printf "HEAD / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$host_hdr" >&3 2>/dev/null || true
        IFS= read -r -t 0.45 -u 3 line 2>/dev/null || true
        if [[ "$line" == HTTP/* ]]; then
          server=""
          hdr=""
          for _ in 1 2 3 4 5 6 7 8; do
            IFS= read -r -t 0.08 -u 3 hdr 2>/dev/null || break
            hdr="${hdr//$'\''\r'\''/}"
            [[ -z "$hdr" ]] && break
            if [[ "${hdr,,}" == server:* ]]; then
              server="${hdr#*:}"
              server="${server#"${server%%[![:space:]]*}"}"
              break
            fi
          done
          if [[ -n "$server" ]]; then
            line="${line//$'\''\r'\''/} ($server)"
          fi
        fi
      fi
      exec 3>&- 3<&- 2>/dev/null || true
      printf "%s" "$line"
    ' _ "$host" "$port" 2>/dev/null | LC_ALL=C tr -cd '\40-\176' || true
  )"
  banner="${banner#"${banner%%[![:space:]]*}"}"
  banner="${banner%"${banner##*[![:space:]]}"}"
  if ((${#banner} > 80)); then
    banner="${banner:0:77}..."
  fi
  printf '%s' "$banner"
}

probe_port() {
  local host="$1"
  local port="$2"
  local outfile="$3"
  local rc=0

  timeout "$TIMEOUT" bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null || rc=$?

  local state banner=""
  if ((rc == 0)); then
    state="open"
    if ((BANNER_GRAB == 1)); then
      banner="$(grab_banner "$host" "$port")"
    fi
  elif ((rc == 124 || rc == 137)); then
    state="filtered"
  else
    state="closed"
  fi

  printf '%d\t%s\t%s\n' "$port" "$state" "$banner" >> "$outfile"
}

should_display_state() {
  case "$1" in
    open) ((SHOW_OPEN == 1)) ;;
    closed) ((SHOW_CLOSED == 1)) ;;
    filtered) ((SHOW_FILTERED == 1)) ;;
    *) return 1 ;;
  esac
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\t'/\\t}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\n'/\\n}"
  printf '%s' "$s"
}

csv_escape() {
  local s="$1"
  if [[ "$s" == *[\",$'\n'$'\r']* ]]; then
    s="${s//\"/\"\"}"
    printf '"%s"' "$s"
  else
    printf '%s' "$s"
  fi
}

format_host_port() {
  local host="$1"
  local port="$2"
  if [[ "$host" == *:* ]]; then
    printf '[%s]:%d' "$host" "$port"
  else
    printf '%s:%d' "$host" "$port"
  fi
}

scan_target() {
  local target_record="$1"
  local raw_results_file="$2"

  local display_target scan_host resolved_ip
  IFS='|' read -r display_target scan_host resolved_ip <<< "$target_record"

  local running=0
  local port
  for port in "${PORTS[@]}"; do
    probe_port "$scan_host" "$port" "$raw_results_file" &
    running=$((running + 1))
    if ((running >= CONCURRENCY)); then
      wait -n 2>/dev/null || true
      running=$((running - 1))
    fi
  done
  wait 2>/dev/null || true
}

emit_output() {
  local content="$1"
  printf '%s' "$content"
  if [[ -n "$OUTPUT_FILE" ]]; then
    printf '%s' "$content" > "$OUTPUT_FILE"
  fi
}

parse_args() {
  while (($# > 0)); do
    case "$1" in
      -p|--ports)
        (($# >= 2)) || { err "option '$1' requires an argument"; return 1; }
        PORT_SPEC="$2"
        PORT_SPEC_SET=1
        shift 2
        ;;
      -p*)
        PORT_SPEC="${1#-p}"
        PORT_SPEC_SET=1
        shift
        ;;
      --ports=*)
        PORT_SPEC="${1#*=}"
        PORT_SPEC_SET=1
        shift
        ;;
      --top-ports)
        (($# >= 2)) || { err "option '$1' requires an argument"; return 1; }
        TOP_N="$2"
        TOP_N_SET=1
        shift 2
        ;;
      --top-ports=*)
        TOP_N="${1#*=}"
        TOP_N_SET=1
        shift
        ;;
      -t|--timeout)
        (($# >= 2)) || { err "option '$1' requires an argument"; return 1; }
        TIMEOUT="$2"
        shift 2
        ;;
      --timeout=*)
        TIMEOUT="${1#*=}"
        shift
        ;;
      -j|--jobs)
        (($# >= 2)) || { err "option '$1' requires an argument"; return 1; }
        CONCURRENCY="$2"
        shift 2
        ;;
      --jobs=*)
        CONCURRENCY="${1#*=}"
        shift
        ;;
      -b|--banner)
        BANNER_GRAB=1
        shift
        ;;
      -4)
        if [[ "$IP_VERSION" == "6" ]]; then
          err "cannot combine -4 and -6"
          return 1
        fi
        IP_VERSION="4"
        shift
        ;;
      -6)
        if [[ "$IP_VERSION" == "4" ]]; then
          err "cannot combine -4 and -6"
          return 1
        fi
        IP_VERSION="6"
        shift
        ;;
      -s|--show)
        (($# >= 2)) || { err "option '$1' requires an argument"; return 1; }
        SHOW_STATES="$2"
        shift 2
        ;;
      --show=*)
        SHOW_STATES="${1#*=}"
        shift
        ;;
      -a|--all)
        SHOW_STATES="all"
        shift
        ;;
      -f|--format)
        (($# >= 2)) || { err "option '$1' requires an argument"; return 1; }
        FORMAT="${2,,}"
        shift 2
        ;;
      --format=*)
        FORMAT="${1#*=}"
        FORMAT="${FORMAT,,}"
        shift
        ;;
      -o|--output)
        (($# >= 2)) || { err "option '$1' requires an argument"; return 1; }
        OUTPUT_FILE="$2"
        shift 2
        ;;
      --output=*)
        OUTPUT_FILE="${1#*=}"
        shift
        ;;
      -iL|--targets-file)
        (($# >= 2)) || { err "option '$1' requires an argument"; return 1; }
        TARGETS_FILE="$2"
        shift 2
        ;;
      --targets-file=*)
        TARGETS_FILE="${1#*=}"
        shift
        ;;
      -q|--quiet)
        QUIET=1
        shift
        ;;
      --no-color)
        OPT_NO_COLOR=1
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      -V|--version)
        printf '%s %s\n' "$PROG_NAME" "$VERSION"
        exit 0
        ;;
      --)
        shift
        while (($# > 0)); do
          RAW_TARGETS+=("$1")
          shift
        done
        ;;
      -*)
        err "unknown option: '$1' (try --help)"
        return 1
        ;;
      *)
        RAW_TARGETS+=("$1")
        shift
        ;;
    esac
  done
}

main() {
  parse_args "$@"

  if ! command -v timeout >/dev/null 2>&1; then
    err "'timeout' command is required but was not found"
    exit 1
  fi

  if ! is_valid_timeout "$TIMEOUT"; then
    err "invalid timeout value: '$TIMEOUT' (must be a positive number)"
    exit 1
  fi
  TIMEOUT="$(awk -v t="$TIMEOUT" 'BEGIN { printf "%g", t }')"

  if ! is_positive_int "$CONCURRENCY"; then
    err "invalid concurrency value: '$CONCURRENCY' (must be a positive integer)"
    exit 1
  fi
  CONCURRENCY=$((10#$CONCURRENCY))

  case "$FORMAT" in
    table|json|csv|grep) ;;
    *)
      err "invalid format '$FORMAT' (expected: table, json, csv, grep)"
      exit 1
      ;;
  esac

  parse_show_states "$SHOW_STATES"
  parse_ports

  local target_parse_rc=0
  parse_targets || target_parse_rc=$?
  if ((${#EXPANDED_TARGETS[@]} == 0)); then
    exit 1
  fi

  if [[ -n "$OUTPUT_FILE" ]]; then
    local out_dir
    out_dir="$(dirname -- "$OUTPUT_FILE")"
    if [[ ! -d "$out_dir" ]]; then
      err "output directory does not exist: '$out_dir'"
      exit 1
    fi
    : > "$OUTPUT_FILE"
  fi

  setup_colors

  if ((QUIET == 0)); then
    load_services
  fi

  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/portscan.XXXXXX")"

  local start_iso start_ns end_iso end_ns total_duration
  start_iso="$(date -Iseconds)"
  start_ns="$(date +%s%N)"

  local total_targets=${#EXPANDED_TARGETS[@]}
  local total_ports=${#PORTS[@]}
  local multi_target=0
  ((total_targets > 1)) && multi_target=1

  local report_buf=""
  if ((QUIET == 0)) && [[ "$FORMAT" == "table" ]]; then
    report_buf+="${C_BOLD}Starting ${PROG_NAME} v${VERSION}${C_RESET} at ${start_iso}"$'\n'
    report_buf+="Scanning ${total_ports} TCP port(s) across ${total_targets} target(s) (timeout=${TIMEOUT}s, jobs=${CONCURRENCY}"
    if ((BANNER_GRAB == 1)); then
      report_buf+=", banner=on"
    fi
    report_buf+=")"$'\n'
  elif ((QUIET == 0)) && [[ "$FORMAT" == "csv" ]]; then
    report_buf+="target,ip,port,protocol,state,service,banner"$'\n'
  fi

  local json_targets_buf=""
  local target_idx=0
  local target_rec

  for target_rec in "${EXPANDED_TARGETS[@]}"; do
    local display_target scan_host resolved_ip
    IFS='|' read -r display_target scan_host resolved_ip <<< "$target_rec"

    local raw_file="${TMP_DIR}/results_${target_idx}.tsv"
    : > "$raw_file"

    local t_start_ns t_end_ns t_dur
    t_start_ns="$(date +%s%N)"
    scan_target "$target_rec" "$raw_file"
    t_end_ns="$(date +%s%N)"
    t_dur="$(awk -v a="$t_start_ns" -v b="$t_end_ns" 'BEGIN { printf "%.2f", (b - a) / 1000000000 }')"

    local sorted_file="${TMP_DIR}/sorted_${target_idx}.tsv"
    sort -n -k1,1 "$raw_file" > "$sorted_file"

    local count_open=0 count_closed=0 count_filtered=0
    local shown_rows=""
    local json_ports_buf=""
    local port state banner svc

    while IFS=$'\t' read -r port state banner; do
      [[ -z "$port" ]] && continue
      case "$state" in
        open) count_open=$((count_open + 1)) ;;
        closed) count_closed=$((count_closed + 1)) ;;
        filtered) count_filtered=$((count_filtered + 1)) ;;
      esac

      should_display_state "$state" || continue
      svc="${SERVICES[$port]:-unknown}"

      if ((QUIET == 1)); then
        if ((multi_target == 1)); then
          shown_rows+="$(format_host_port "$display_target" "$port")"$'\n'
        else
          shown_rows+="${port}"$'\n'
        fi
        continue
      fi

      case "$FORMAT" in
        table)
          local state_color="$C_RESET"
          case "$state" in
            open) state_color="$C_GREEN" ;;
            filtered) state_color="$C_YELLOW" ;;
            closed) state_color="$C_RED" ;;
          esac
          local port_col="${port}/tcp"
          if ((BANNER_GRAB == 1)); then
            shown_rows+="$(printf '%-11s %s%-10s%s %-16s %s' \
              "$port_col" "$state_color" "$state" "$C_RESET" "$svc" "$banner")"$'\n'
          else
            shown_rows+="$(printf '%-11s %s%-10s%s %s' \
              "$port_col" "$state_color" "$state" "$C_RESET" "$svc")"$'\n'
          fi
          ;;
        csv)
          shown_rows+="$(printf '%s,%s,%d,tcp,%s,%s,%s' \
            "$(csv_escape "$display_target")" \
            "$(csv_escape "$resolved_ip")" \
            "$port" \
            "$state" \
            "$(csv_escape "$svc")" \
            "$(csv_escape "$banner")")"$'\n'
          ;;
        grep)
          shown_rows+="$(printf '%s\t%d/tcp\t%s\t%s\t%s' \
            "$display_target" "$port" "$state" "$svc" "$banner")"$'\n'
          ;;
        json)
          local port_obj
          port_obj="$(printf '{"port":%d,"protocol":"tcp","state":"%s","service":"%s","banner":"%s"}' \
            "$port" \
            "$(json_escape "$state")" \
            "$(json_escape "$svc")" \
            "$(json_escape "$banner")")"
          if [[ -n "$json_ports_buf" ]]; then
            json_ports_buf+=",$port_obj"
          else
            json_ports_buf="$port_obj"
          fi
          ;;
      esac
    done < "$sorted_file"

    if ((QUIET == 1)); then
      report_buf+="$shown_rows"
    else
      case "$FORMAT" in
        table)
          report_buf+=$'\n'
          if [[ "$display_target" == "$resolved_ip" ]]; then
            report_buf+="${C_CYAN}${C_BOLD}Scan report for ${display_target}${C_RESET}"$'\n'
          else
            report_buf+="${C_CYAN}${C_BOLD}Scan report for ${display_target}${C_RESET} (${resolved_ip})"$'\n'
          fi
          if [[ -n "$shown_rows" ]]; then
            if ((BANNER_GRAB == 1)); then
              report_buf+="$(printf '%s%-11s %-10s %-16s %s%s' "$C_BOLD" "PORT" "STATE" "SERVICE" "BANNER" "$C_RESET")"$'\n'
            else
              report_buf+="$(printf '%s%-11s %-10s %s%s' "$C_BOLD" "PORT" "STATE" "SERVICE" "$C_RESET")"$'\n'
            fi
            report_buf+="$shown_rows"
          else
            report_buf+="${C_DIM}No matching ports found for filter (${SHOW_STATES}).${C_RESET}"$'\n'
          fi
          report_buf+="${C_DIM}Summary: ${count_open} open, ${count_closed} closed, ${count_filtered} filtered (${total_ports} total) in ${t_dur}s${C_RESET}"$'\n'
          ;;
        csv|grep)
          report_buf+="$shown_rows"
          ;;
        json)
          local target_obj
          target_obj="$(printf '{"target":"%s","resolved_ip":"%s","duration_seconds":%s,"summary":{"open":%d,"closed":%d,"filtered":%d,"total":%d},"ports":[%s]}' \
            "$(json_escape "$display_target")" \
            "$(json_escape "$resolved_ip")" \
            "$t_dur" \
            "$count_open" \
            "$count_closed" \
            "$count_filtered" \
            "$total_ports" \
            "$json_ports_buf")"
          if [[ -n "$json_targets_buf" ]]; then
            json_targets_buf+=",$target_obj"
          else
            json_targets_buf="$target_obj"
          fi
          ;;
      esac
    fi

    target_idx=$((target_idx + 1))
  done

  end_iso="$(date -Iseconds)"
  end_ns="$(date +%s%N)"
  total_duration="$(awk -v a="$start_ns" -v b="$end_ns" 'BEGIN { printf "%.2f", (b - a) / 1000000000 }')"

  if ((QUIET == 0)) && [[ "$FORMAT" == "json" ]]; then
    local banner_bool="false"
    ((BANNER_GRAB == 1)) && banner_bool="true"
    report_buf="$(printf '{"scanner":"%s","version":"%s","started_at":"%s","finished_at":"%s","duration_seconds":%s,"options":{"timeout":%s,"concurrency":%d,"banner_grab":%s,"show":"%s"},"targets":[%s]}\n' \
      "$(json_escape "$PROG_NAME")" \
      "$VERSION" \
      "$start_iso" \
      "$end_iso" \
      "$total_duration" \
      "$TIMEOUT" \
      "$CONCURRENCY" \
      "$banner_bool" \
      "$(json_escape "$SHOW_STATES")" \
      "$json_targets_buf")"
  fi

  emit_output "$report_buf"
  exit "$target_parse_rc"
}

main "$@"
