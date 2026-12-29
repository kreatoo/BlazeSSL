#!/bin/sh
# ci/load-test.sh LIBDIR
#
# Run the installed TLS-consuming programs against the libssl found in LIBDIR.
# Each program is first checked with LD_DEBUG=libs to ensure that it really
# resolves libssl from LIBDIR, then run with LD_BIND_NOW=1 and
# LD_LIBRARY_PATH=LIBDIR.  One line is printed per program and the exit status
# is non-zero on any failure or if no program was tested.

set -u
LC_ALL=C
export LC_ALL

usage() {
    echo "usage: $0 LIBDIR" >&2
    exit 2
}

if [ "$#" -ne 1 ]; then
    usage
fi

raw_libdir=$1
case $raw_libdir in
    -*) raw_libdir=./$raw_libdir ;;
esac
if [ ! -d "$raw_libdir" ]; then
    echo "load-test: LIBDIR is not a directory: $1" >&2
    exit 2
fi
libdir=$(CDPATH= cd -P "$raw_libdir" && pwd -P) || exit 2

workdir=$(mktemp -d "${TMPDIR:-/tmp}/blaze-load-test.XXXXXX") || exit 2
trap 'rm -rf "$workdir"' 0 1 2 15

failures=0
tested=0

# Collapse stdin (or a named file) into a single whitespace-normalised line.
one_line() {
    if [ "$#" -gt 0 ]; then
        tr '\n\r\t' '   ' < "$1" 2>/dev/null
    else
        tr '\n\r\t' '   '
    fi | tr -s '[:space:]' ' ' | sed 's/^ *//; s/ *$//'
}

# Return the first loader diagnostic in $1, if any.  LD_DEBUG=libs trace lines
# begin with "<pid>:" and include harmless diagnostics for optional dlopen()ed
# plugins (e.g. sasldb) that are not fatal to the program; drop those traces.
first_loader_error() {
    sed '/^[[:space:]]*[0-9][0-9]*:/d' "$1" 2>/dev/null | \
    sed -n \
        -e '/error while loading shared libraries:/{p;q;}' \
        -e '/symbol lookup error:/{p;q;}' \
        -e '/undefined symbol:/{p;q;}' \
        -e '/cannot open shared object file/{p;q;}' \
        -e '/version .* not found/{p;q;}' | one_line
}

# probe NAME COMMAND...
# Run COMMAND with LD_DEBUG=libs and LD_LIBRARY_PATH=LIBDIR, inspect whether
# libssl was loaded from LIBDIR.  Sets:
#   P_KIND = ok | fail | skip
#   P_MSG (for fail), P_REASON (for skip)
probe() {
    probe_name=$1
    shift
    pre="$workdir/pre-$probe_name"
    : > "$pre"
    env LD_DEBUG=libs LD_LIBRARY_PATH="$libdir" "$@" > "$pre" 2>&1

    err=$(first_loader_error "$pre")
    if [ -n "$err" ]; then
        P_KIND=fail
        P_MSG=$err
        return 0
    fi

    # glibc prints "calling init: <path>" for every library it relocates and
    # initialises, including those opened later via dlopen (python _ssl).
    paths=$(sed -n 's/.*calling init: \([^ ]*libssl\.so[^ ]*\).*/\1/p' "$pre" | sort -u)
    if [ -z "$paths" ]; then
        P_KIND=skip
        P_REASON="does not load libssl"
        return 0
    fi

    inside=0
    outside=""
    any_present=0
    for path in $paths; do
        case $path in
            "$libdir"/*)
                inside=$((inside + 1))
                ;;
            *)
                outside="$outside $path"
                base=${path##*/}
                if [ -e "$libdir/$base" ]; then
                    any_present=1
                fi
                ;;
        esac
    done

    if [ "$inside" -eq 0 ]; then
        if [ "$any_present" -eq 0 ]; then
            bases=$(printf '%s\n' $paths | sed 's#.*/##' | sort -u | tr '\n' ' ')
            bases=$(printf '%s' "$bases" | sed 's/ *$//')
            P_KIND=skip
            P_REASON="links $bases, which LIBDIR does not provide"
        else
            P_KIND=fail
            P_MSG="libssl resolved from$outside instead of $libdir"
        fi
        return 0
    fi

    for path in $outside; do
        base=${path##*/}
        if [ -e "$libdir/$base" ]; then
            P_KIND=fail
            P_MSG="$base resolved from $path instead of $libdir"
            return 0
        fi
    done
    P_KIND=ok
    return 0
}

report_probe_failure() {
    name=$1
    case $P_KIND in
        fail)
            printf '%s: failed: %s\n' "$name" "$P_MSG"
            failures=$((failures + 1))
            return 1
            ;;
        skip)
            printf '%s: skipped: %s\n' "$name" "$P_REASON"
            return 1
            ;;
    esac
    return 0
}

run_actual() {
    # run_actual NAME COMMAND...
    name=$1
    shift
    out="$workdir/out-$name"
    : > "$out"
    env LD_BIND_NOW=1 LD_LIBRARY_PATH="$libdir" "$@" > "$out" 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then
        printf '%s: ok\n' "$name"
        tested=$((tested + 1))
        return 0
    fi
    msg=$(first_loader_error "$out")
    if [ -z "$msg" ]; then
        msg=$(one_line "$out")
    fi
    if [ -z "$msg" ]; then
        msg="exited with status $rc"
    fi
    printf '%s: failed: %s\n' "$name" "$msg"
    failures=$((failures + 1))
    return 1
}

run_program() {
    # run_program NAME COMMAND...
    name=$1
    shift
    if ! command -v "$1" >/dev/null 2>&1; then
        printf '%s: skipped: %s is not installed\n' "$name" "$1"
        return 0
    fi
    probe "$name" "$@"
    if ! report_probe_failure "$name"; then
        return 0
    fi
    run_actual "$name" "$@"
    return 0
}

run_program nginx nginx -V
run_program haproxy haproxy -vv
run_program curl curl --version
run_program python3 python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'
run_program openssl openssl version
run_program psql psql --version
run_program redis-server redis-server --version

# apachectl -v itself does not load modules; mod_ssl is what links libssl.
# Require a configured mod_ssl, verify mod_ssl's libssl resolution, then run
# apachectl -v and apachectl -M with LD_BIND_NOW.
run_apache() {
    name=apachectl
    if ! command -v apachectl >/dev/null 2>&1; then
        printf '%s: skipped: apachectl is not installed\n' "$name"
        return 0
    fi
    if ! apachectl -M 2>/dev/null | grep -q 'ssl_module'; then
        printf '%s: skipped: mod_ssl is not enabled\n' "$name"
        return 0
    fi
    probe "$name" apachectl -M
    if ! report_probe_failure "$name"; then
        return 0
    fi

    out="$workdir/out-$name"
    : > "$out"
    env LD_BIND_NOW=1 LD_LIBRARY_PATH="$libdir" apachectl -v >> "$out" 2>&1
    rc1=$?
    env LD_BIND_NOW=1 LD_LIBRARY_PATH="$libdir" apachectl -M >> "$out" 2>&1
    rc2=$?
    if [ "$rc1" -eq 0 ] && [ "$rc2" -eq 0 ]; then
        printf '%s: ok\n' "$name"
        tested=$((tested + 1))
        return 0
    fi
    msg=$(first_loader_error "$out")
    if [ -z "$msg" ]; then
        msg=$(one_line "$out")
    fi
    if [ -z "$msg" ]; then
        msg="exited with status $rc1/$rc2"
    fi
    printf '%s: failed: %s\n' "$name" "$msg"
    failures=$((failures + 1))
    return 0
}
run_apache

run_program php php -v

if [ "$failures" -ne 0 ]; then
    echo "load-test: $failures failure(s), $tested program(s) passed" >&2
    exit 1
fi
if [ "$tested" -eq 0 ]; then
    echo "load-test: no programs were tested" >&2
    exit 1
fi
echo "load-test: $tested program(s) passed" >&2
exit 0
