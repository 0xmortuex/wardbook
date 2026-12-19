#!/bin/sh
set -eu
unit=wardbook-audit.service
source_dir=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
template="$source_dir/$unit"
destination="/etc/systemd/system/$unit"
venv=/opt/wardbook/venv
journal=/var/lib/wardbook/journal

refuse() { echo "Refusing to register: $*" >&2; exit 1; }
tab=$(printf '\t')

# Ownership and mode checks only; this script never changes them.
check_one() { # PATH [EXTRA_OWNER_UID]: owned by root (or the extra owner), no group/other write, no extended ACL
  [ -e "$1" ] || refuse "$1 does not exist."
  [ -L "$1" ] && refuse "$1 is a symbolic link; name its target instead."
  meta=$(stat -c '%u %g %A' -- "$1")
  set -- "$1" "${2:-0}" $meta
  [ "$3" = 0 ] || [ "$3" = "$2" ] || refuse "$1 is owned by uid $3; only root may own what the service executes or trusts."
  case $5 in ????????w?|????????w?*) refuse "$1 is writable by every user ($5)." ;; esac
  case $5 in ?????w*) [ "$4" = 0 ] || refuse "$1 is writable by group gid $4 ($5)." ;; esac
  case $(ls -ld -- "$1") in ??????????+*) refuse "$1 has an extended ACL; remove it or review who it grants write access." ;; esac
}
check_ancestors() { # PATH: every parent up to / resists replacement by a non-root user
  dir=$(dirname -- "$1")
  while :; do
    check_one "$dir"
    [ "$dir" = / ] && break
    dir=$(dirname -- "$dir")
  done
}
check_tree() { # DIR [EXTRA_OWNER_UID]
  owner=${2:-0}
  check_one "$1" "$owner"
  bad=$(find "$1" -xdev ! -type l \( \( ! -uid 0 ! -uid "$owner" \) -o -perm -0002 -o \( -perm -0020 ! -gid 0 \) \) -print -quit)
  [ -z "$bad" ] || refuse "$bad is not owned by root or is writable by a non-root user or group."
  acl=$(find "$1" -xdev ! -type l -exec ls -ld -- {} + | grep -m 1 '^..........+' || true)
  [ -z "$acl" ] || refuse "an entry under $1 has an extended ACL: $acl"
  check_ancestors "$1"
}
check_private() { # DIR: nothing in it may be readable, writable or searchable by group or others
  open=$(find "$1" -xdev ! -type l -perm /077 -print -quit)
  [ -z "$open" ] || refuse "$open grants group or other access; the journal must be closed to everyone but root and wardbook (chmod -R go= $1)."
}
check_pth() { # SITE_DIR: read each .pth line as Python's site module does; every path it adds must pass check_tree
  for pth_file in "$1"/*.pth "$1"/.*.pth; do
    [ -e "$pth_file" ] || [ -L "$pth_file" ] || continue
    check_one "$pth_file"
    while IFS= read -r pth_line || [ -n "$pth_line" ]; do
      case $pth_line in '#'*) continue ;; esac
      case $pth_line in *[![:space:]]*) ;; *) continue ;; esac
      case $pth_line in 'import '*|"import$tab"*) refuse "$pth_file contains an import line, which runs code in the service at every start." ;; esac
      pth_entry=${pth_line%"${pth_line##*[![:space:]]}"} # right-trimmed, as Python does
      case $pth_entry in /*) ;; *) pth_entry="$1/$pth_entry" ;; esac # an absolute line stays absolute
      pth_target=$(realpath -m -s -- "$pth_entry") # lexical, like os.path.abspath; links are refused below
      [ -e "$pth_target" ] || refuse "$pth_file adds $pth_target, which does not exist; whoever can create it would add code. Remove the stale entry."
      if [ -d "$pth_target" ]; then check_tree "$pth_target"; else check_one "$pth_target"; check_ancestors "$pth_target"; fi
    done < "$pth_file"
  done
}
check_inputs() {
  [ -f "$venv/pyvenv.cfg" ] || refuse "$venv is not a virtual environment."
  check_tree "$venv"
  real=$(readlink -f -- "$venv/bin/python")
  check_one "$real"
  check_ancestors "$real"
  # The standard library is code the interpreter loads as it starts: find and check it before running anything.
  set -- "$venv"/lib/python3.*/site-packages
  [ "$#" = 1 ] && [ -d "$1" ] || refuse "$venv must hold exactly one lib/python3.X/site-packages."
  site=$1
  stdlib="$(dirname -- "$(dirname -- "$real")")/lib/$(basename -- "$(dirname -- "$site")")"
  [ -f "$stdlib/os.py" ] || refuse "no standard library at $stdlib for $real."
  check_tree "$stdlib"
  reported=$("$real" -I -S -c 'import sysconfig; print(sysconfig.get_path("stdlib"))')
  [ "$reported" = "$stdlib" ] || refuse "$real reports its standard library at $reported, not the checked $stdlib."
  [ -f "$site/wardbook/__init__.py" ] ||
    refuse "wardbook is not installed into $venv (editable installs are not accepted)."
  check_pth "$site"
  for input in /etc/wardbook/wardbook.toml /etc/wardbook/wardbook.toml.sig /etc/wardbook/allowed_signers; do
    check_one "$input"
  done
  check_one /etc/wardbook
  check_ancestors /etc/wardbook
  # The journal is the one place the service writes: owned by the service user or root, closed to others. Readers are
  # refused too: a process holding writer.lock or a segment open can freeze recording and verification.
  service_uid=$(id -u wardbook)
  check_one /var/lib/wardbook "$service_uid"
  check_tree "$journal" "$service_uid"
  check_private "$journal"
}
check_source() { # SOURCE: the service user must be able to read the log the signed configuration selects
  case $1 in
    auditd) log=/var/log/audit/audit.log
            hint='Set log_group = wardbook in /etc/audit/auditd.conf and restart auditd so it creates readable logs.' ;;
    dpkg) log=/var/log/dpkg.log; hint='Grant read access to the wardbook user, for example through the adm group.' ;;
    *) echo "unknown source: $1 (expected auditd or dpkg)" >&2; exit 2 ;;
  esac
  runuser -u wardbook -- test -r "$log" || refuse "user wardbook cannot read $log. $hint"
}

case "${1:-}" in
  register)
    shift
    [ "$#" -gt 0 ] || { echo "usage: sh $0 register auditd|dpkg..." >&2; exit 2; }
    if [ -e "$destination" ] || [ -L "$destination" ] || systemctl cat "$unit" >/dev/null 2>&1; then
      echo 'Service name already exists. Inspect the existing definition.' >&2
      exit 1
    fi
    id wardbook >/dev/null
    for input in "$venv/bin/python" /etc/wardbook/wardbook.toml /etc/wardbook/wardbook.toml.sig /etc/wardbook/allowed_signers "$journal/identity.json"; do
      [ -f "$input" ] || { echo "Missing service input: $input" >&2; exit 1; }
    done
    check_inputs
    for source in "$@"; do check_source "$source"; done
    stage=$(mktemp /etc/systemd/system/.wardbook-unit.XXXXXX)
    trap 'rm -f -- "$stage"' EXIT
    install -m 0644 "$template" "$stage"
    ln -- "$stage" "$destination"
    systemctl daemon-reload
    systemctl enable "$unit"
    echo 'Permission checks passed. Registered for boot.'
    ;;
  remove)
    if [ ! -e "$destination" ] && [ ! -L "$destination" ]; then exit 0; fi
    if [ -L "$destination" ] || ! cmp -s -- "$template" "$destination"; then
      echo 'Installed unit differs from this release. Review it before removal.' >&2
      exit 1
    fi
    systemctl disable --now "$unit"
    rm -- "$destination"
    systemctl daemon-reload
    ;;
  *) echo "usage: sh $0 register auditd|dpkg... | remove" >&2; exit 2 ;;
esac
