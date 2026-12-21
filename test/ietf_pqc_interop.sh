#!/usr/bin/env bash
#
# Copyright (c) The mldsa-native-provider authors
# SPDX-License-Identifier: Apache-2.0
#
# IETF PQC certificate interoperability test for the mldsa-native provider.
#
# Consumes the ML-DSA artifacts published by many independent implementations at
# https://github.com/IETF-Hackathon/pqc-certificates and, using ONLY our
# provider for the ML-DSA operations, checks that:
#   * each implementation's self-signed ML-DSA trust-anchor certificate verifies
#     (our provider validates their signature and parses their SPKI), and
#   * every private-key form they ship (seed / expandedKey / both) loads, and a
#     signature made with it verifies against the certificate's public key.
#
# The corpus is third-party data and can itself be wrong (say, a private key
# that does not belong to the certificate published with it). A failed check
# is therefore classified once all implementations have been tested:
#   NOTE  the corpus file is at fault. Requires BOTH: the same check (same
#         level, same key form) passes for at least one other implementation,
#         AND, where OpenSSL's default provider has ML-DSA (3.5+), it reaches
#         the same verdict on the file independently of this provider.
#   FAIL  anything else: no other implementation passes the check, or the
#         default provider handles the file where ours does not.
# Notes print their reason, are counted in the summary and, in GitHub Actions,
# are listed in the job summary; they do not fail the test.
#
# Exit codes: 0 = no FAIL, 1 = a FAIL, 77 = skipped (no network / repo
# unavailable / nothing to test) so ctest can mark it SKIPPED.
#
# Configuration via environment or flags:
#   OPENSSL           openssl binary               (--openssl)
#   OPENSSL_LIBPATH   prepended to LD_LIBRARY_PATH  (--libpath)
#   MODULE_DIR        OPENSSL_MODULES (provider .so dir) (--module-dir)
#   PQC_CERTS_DIR     existing checkout of pqc-certificates (else fetched)
#   PQC_CERTS_URL     clone URL (default IETF-Hackathon/pqc-certificates)
#   PQC_CERTS_REF     corpus commit to fetch (default: the current corpus)

set -u

OPENSSL="${OPENSSL:-openssl}"
OPENSSL_LIBPATH="${OPENSSL_LIBPATH:-}"
MODULE_DIR="${MODULE_DIR:-}"
PQC_CERTS_DIR="${PQC_CERTS_DIR:-}"
PQC_CERTS_URL="${PQC_CERTS_URL:-https://github.com/IETF-Hackathon/pqc-certificates.git}"
PQC_CERTS_REF="${PQC_CERTS_REF:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --openssl)     OPENSSL="$2"; shift 2 ;;
        --libpath)     OPENSSL_LIBPATH="$2"; shift 2 ;;
        --module-dir)  MODULE_DIR="$2"; shift 2 ;;
        --certs-dir)   PQC_CERTS_DIR="$2"; shift 2 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done

[ -n "$OPENSSL_LIBPATH" ] && export LD_LIBRARY_PATH="$OPENSSL_LIBPATH${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
[ -n "$MODULE_DIR" ] && export OPENSSL_MODULES="$MODULE_DIR"

# Our provider must handle the ML-DSA ops; default is loaded for everything else.
PROV=(-provider mldsanative -provider default -propquery "?provider=mldsanative")

skip() { echo "SKIP: $*"; exit 77; }

command -v unzip >/dev/null 2>&1 || skip "unzip not available"
"$OPENSSL" list -providers -provider mldsanative >/dev/null 2>&1 \
    || skip "mldsanative provider not loadable (OPENSSL_MODULES=$OPENSSL_MODULES)"

# This provider supplies the ML-DSA X.509 machinery (OID/sigid registration plus
# SPKI/PKCS#8 codecs) on OpenSSL < 3.5, where libcrypto has no native ML-DSA, so
# the interop runs across the whole 3.2+ range -- no version gate needed. Every
# openssl invocation below passes ${PROV[@]} so the provider is available.

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ -z "$PQC_CERTS_DIR" ]; then
    echo "Fetching $PQC_CERTS_URL at ${PQC_CERTS_REF:-default branch} ..."
    if [ -n "$PQC_CERTS_REF" ]; then
        git init -q "$WORK/repo" \
            && git -C "$WORK/repo" fetch -q --depth 1 "$PQC_CERTS_URL" \
                   "$PQC_CERTS_REF" >/dev/null 2>&1 \
            && git -C "$WORK/repo" checkout -q FETCH_HEAD >/dev/null 2>&1 \
            || skip "could not fetch pqc-certificates at $PQC_CERTS_REF (no network?)"
    elif ! git clone --depth 1 "$PQC_CERTS_URL" "$WORK/repo" >/dev/null 2>&1; then
        skip "could not clone pqc-certificates (no network?)"
    fi
    PQC_CERTS_DIR="$WORK/repo"
fi
[ -d "$PQC_CERTS_DIR/providers" ] || skip "no providers/ in $PQC_CERTS_DIR"

MSG="$WORK/msg.txt"
echo "mldsa-native-provider IETF interop probe" > "$MSG"

# Pure ML-DSA parameter sets: level -> last OID arc.
LEVELS=(44 65 87)
ARCS=(17 18 19)

pass=0; fail=0; providers_seen=0

# Verify a self-signed TA cert with our provider; echo its pubkey PEM path.
verify_cert() {   # $1 = ta.der
    local ta="$1" pem="$1.pem" pub="$1.pub.pem"
    # Every step needs ${PROV[@]}: below OpenSSL 3.5 libcrypto has no native
    # ML-DSA, so decoding the certificate's public key relies on this provider.
    "$OPENSSL" x509 "${PROV[@]}" -inform DER -in "$ta" -out "$pem" \
        2>/dev/null || return 1
    "$OPENSSL" verify "${PROV[@]}" -check_ss_sig -CAfile "$pem" "$pem" \
        >/dev/null 2>&1 || return 1
    "$OPENSSL" x509 "${PROV[@]}" -in "$pem" -pubkey -noout -out "$pub" \
        2>/dev/null || return 1
    echo "$pub"
}

# Sign MSG with a private-key DER (our provider) and verify against a pub PEM.
sign_verify_key() {   # $1 = priv der ; $2 = pub pem
    local key="$1" pub="$2" sig="$1.sig"
    "$OPENSSL" pkeyutl "${PROV[@]}" -sign -inkey "$key" -keyform DER \
        -rawin -in "$MSG" -out "$sig" 2>/dev/null || return 1
    "$OPENSSL" pkeyutl -provider mldsanative -provider default \
        -propquery "?provider=mldsanative" -verify -pubin -inkey "$pub" \
        -rawin -in "$MSG" -sigfile "$sig" >/dev/null 2>&1 || return 1
    return 0
}

# Derive a private key's own public key with our provider (round-trip decode).
own_pub() {   # $1 = priv der ; echoes pub pem path
    local key="$1" pub="$1.own.pem"
    "$OPENSSL" pkey "${PROV[@]}" -in "$key" -inform DER -pubout -out "$pub" \
        2>/dev/null || return 1
    echo "$pub"
}

# ---- Independent verdicts from OpenSSL's default provider (3.5+ only) ----
# Probe: does the default provider serve ML-DSA? Below 3.5 it does not, and
# the classification relies on the other implementations alone.
DEF=(-provider default)
HAVE_DEF_MLDSA=0
"$OPENSSL" list -signature-algorithms "${DEF[@]}" 2>/dev/null \
    | grep -q 'ML-DSA-65.*@ default' && HAVE_DEF_MLDSA=1

# 0 = the default provider verifies the self-signed TA cert, 1 = it does not.
def_ta_ok() {   # $1 = ta.der
    local ta="$1" pem="$1.def.pem"
    "$OPENSSL" x509 "${DEF[@]}" -inform DER -in "$ta" -out "$pem" \
        2>/dev/null || return 1
    "$OPENSSL" verify "${DEF[@]}" -check_ss_sig -CAfile "$pem" "$pem" \
        >/dev/null 2>&1
}

# 0 = the default provider loads the key and verifies a signature made with it
# under the key's own public key, 1 = it does not.
def_key_ok() {   # $1 = priv der
    local key="$1" pub="$1.def.pub" sig="$1.def.sig"
    "$OPENSSL" pkey "${DEF[@]}" -inform DER -in "$key" -pubout -out "$pub" \
        2>/dev/null || return 1
    "$OPENSSL" pkeyutl "${DEF[@]}" -sign -inkey "$key" -keyform DER \
        -rawin -in "$MSG" -out "$sig" 2>/dev/null || return 1
    "$OPENSSL" pkeyutl "${DEF[@]}" -verify -pubin -inkey "$pub" \
        -rawin -in "$MSG" -sigfile "$sig" >/dev/null 2>&1
}

# 0 = per the default provider, key and cert are a key pair; 1 = they are not;
# 2 = it cannot tell (cannot read one of the files).
def_pair() {   # $1 = priv der ; $2 = ta.der
    local key="$1" ta="$2"
    "$OPENSSL" pkey "${DEF[@]}" -inform DER -in "$key" -pubout \
        -out "$key.def.pub" 2>/dev/null || return 2
    "$OPENSSL" x509 "${DEF[@]}" -inform DER -in "$ta" -pubkey -noout \
        -out "$ta.def.certpub" 2>/dev/null || return 2
    cmp -s "$key.def.pub" "$ta.def.certpub" && return 0
    return 1
}

# ---- Run every check; record passes per check, defer failures ----
# A check is identified by kind|level|form: kind = ta, self or cert; form = the
# key form (seed_priv.der, ...) or "ta".
declare -A PASSED_BY   # check -> " prov1 prov2 ... " that passed it
FAILURES=()            # "kind|lvl|form|prov|key|ta"

record_pass() {   # $1 = check ; $2 = prov
    PASSED_BY[$1]="${PASSED_BY[$1]:- }$2 "
    pass=$((pass+1))
}

check_label() {   # $1 = kind ; $2 = form
    case "$1" in
        ta)   echo "TA cert verify" ;;
        self) echo "key $2 (self)" ;;
        cert) echo "key $2 (vs cert)" ;;
    esac
}

for pdir in "$PQC_CERTS_DIR"/providers/*/; do
    prov="$(basename "$pdir")"
    zip="$(ls "$pdir"artifacts_certs_r*.zip 2>/dev/null | sort -V | tail -1)"
    [ -z "$zip" ] && continue
    out="$WORK/$prov"; mkdir -p "$out"
    unzip -o -q "$zip" -d "$out" 2>/dev/null || continue

    prov_has=0
    for i in 0 1 2; do
        lvl="${LEVELS[$i]}"; arc="${ARCS[$i]}"
        oid="2.16.840.1.101.3.4.3.${arc}"
        # Exact pure-ML-DSA names only (excludes composites like ml-dsa-65-ecdsa).
        ta="$(find "$out" -type f -name "ml-dsa-${lvl}-${oid}_ta.der" 2>/dev/null | head -1)"

        certpub=""
        if [ -n "$ta" ]; then
            prov_has=1
            if certpub="$(verify_cert "$ta")"; then
                record_pass "ta|$lvl|ta" "$prov"
                echo "  ok    $prov  ML-DSA-$lvl  TA cert verified"
            else
                FAILURES+=("ta|$lvl|ta|$prov||$ta")
                echo "  x     $prov  ML-DSA-$lvl  TA cert verify (classified below)"
                certpub=""
            fi
        fi

        while IFS= read -r key; do
            [ -n "$key" ] || continue
            prov_has=1
            form="$(basename "$key")"; form="${form##*_${oid}_}"
            # Round-trip: our provider decodes the key and its own pub verifies.
            if ownpub="$(own_pub "$key")" && sign_verify_key "$key" "$ownpub"; then
                record_pass "self|$lvl|$form" "$prov"
                echo "  ok    $prov  ML-DSA-$lvl  key $form (self)"
            else
                FAILURES+=("self|$lvl|$form|$prov|$key|")
                echo "  x     $prov  ML-DSA-$lvl  key $form (self) (classified below)"
                continue
            fi
            # If a cert is present, the key must match the published identity.
            if [ -n "$certpub" ]; then
                if sign_verify_key "$key" "$certpub"; then
                    record_pass "cert|$lvl|$form" "$prov"
                    echo "  ok    $prov  ML-DSA-$lvl  key $form (vs cert)"
                else
                    FAILURES+=("cert|$lvl|$form|$prov|$key|$ta")
                    echo "  x     $prov  ML-DSA-$lvl  key $form (vs cert) (classified below)"
                fi
            fi
        done < <(find "$out" -type f -name "ml-dsa-${lvl}-${oid}_*priv*.der" 2>/dev/null)
    done
    [ "$prov_has" = 1 ] && providers_seen=$((providers_seen+1))
done

[ "$providers_seen" -eq 0 ] && skip "no ML-DSA artifacts found"

# ---- Classify failures: corpus data (NOTE) or this provider (FAIL) ----
notes=0; NOTE_LINES=()
if [ "${#FAILURES[@]}" -gt 0 ]; then
    echo
    echo "Failed checks, classified:"
fi
for f in "${FAILURES[@]}"; do
    IFS='|' read -r kind lvl form prov key ta <<< "$f"
    what="$prov  ML-DSA-$lvl  $(check_label "$kind" "$form")"
    # Probe 1: other implementations that pass the same check.
    others=0
    for p in ${PASSED_BY["$kind|$lvl|$form"]:-}; do
        [ "$p" != "$prov" ] && others=$((others+1))
    done
    if [ "$others" -eq 0 ]; then
        echo "  FAIL  $what: no other implementation passes this check"
        fail=$((fail+1)); continue
    fi
    peers="passes for $others other implementation(s)"
    # Probe 2 (3.5+): the default provider's own verdict on the file.
    if [ "$HAVE_DEF_MLDSA" = 1 ]; then
        confirmed=0   # 1 = the default provider also finds the file faulty
        case "$kind" in
            ta)   def_ta_ok "$ta" || confirmed=1
                  why="the default provider cannot verify this TA cert either" ;;
            self) def_key_ok "$key" || confirmed=1
                  why="the default provider cannot use this key either" ;;
            cert) def_pair "$key" "$ta"; [ $? -eq 1 ] && confirmed=1
                  why="per the default provider, this key and the TA cert are not a key pair" ;;
        esac
        if [ "$confirmed" -eq 0 ]; then
            echo "  FAIL  $what: the default provider handles this file, this provider does not"
            fail=$((fail+1)); continue
        fi
        reason="corpus data: $why; the check $peers"
    else
        reason="corpus data: the check $peers (no OpenSSL ML-DSA below 3.5 to cross-check)"
    fi
    echo "  NOTE  $what: $reason"
    NOTE_LINES+=("$what: $reason")
    notes=$((notes+1))
done

echo
echo "IETF pqc-certificates interop: $providers_seen implementations, $pass checks passed, $notes noted (corpus data), $fail failed"

# Notes don't fail the test, and ctest hides a passing test's output: list
# them in the GitHub Actions job summary so they stay visible.
if [ "$notes" -gt 0 ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "### IETF pqc-certificates: $notes check(s) noted as corpus data"
        for l in "${NOTE_LINES[@]}"; do echo "- $l"; done
    } >> "$GITHUB_STEP_SUMMARY"
fi

[ "$fail" -eq 0 ] || exit 1
exit 0
