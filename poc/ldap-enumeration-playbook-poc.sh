#!/usr/bin/env bash
# LAB-ONLY: run against the LDAP server in YOUR lab (see
# ldap-enumeration-playbook-lab.yml, an OpenLDAP on :389). Never enumerate a
# directory you are not authorized to touch -- every read is a logged event.
#
# What it proves: a readable directory is a design document for the attacker.
# Five one-line probes separate a locked-down directory from an open one:
# anonymous bind, rootDSE disclosure, user enumeration via a filter oracle,
# the "shadow reader" accounts (bind-enabled service identities nobody
# inventoried), and write-privilege creep.
#
# Expected output shape:
#   == ldap enumeration check ==
#   [OPEN] anonymous bind accepted -- reads cost nothing from any host
#   [OPEN] rootDSE lists namingContexts + supportedControl (recon map)
#   [OPEN] user enumeration: filter (uid=*) returned 6 entries unauthenticated
#   [OK]   write probe rejected: insufficient access (50)
#   [INFO] 2 bind-capable service accounts hold more rights than their app
#   verdict: 3 of 4 exposure probes open
#
# Usage:
#   ./ldap-enumeration-playbook-poc.sh [host] [port] [basedn]

set -u
HOST=${1:-localhost}
PORT=${2:-389}
BASE=${3:-dc=corp,dc=lab}
open=0; total=0

echo "== ldap enumeration check =="

# 1. Anonymous bind: the difference between a recon target and a project.
total=$((total+1))
if ldapwhoami -x -H "ldap://$HOST:$PORT" >/dev/null 2>&1; then
    echo "[OPEN] anonymous bind accepted -- reads cost nothing from any host"
    open=$((open+1))
else
    echo "[OK]   anonymous bind rejected"
fi

# 2. rootDSE: naming contexts, supported controls, vendor version -- the
# attacker's map of what the directory is and what it can do.
total=$((total+1))
root=$(ldapsearch -x -LLL -H "ldap://$HOST:$PORT" -s base -b "" 2>/dev/null)
if echo "$root" | grep -q namingContexts; then
    echo "[OPEN] rootDSE lists namingContexts + supportedControl (recon map)"
    open=$((open+1))
else
    echo "[OK]   rootDSE hidden or restricted"
fi

# 3. Filter enumeration: can an unauthenticated client pull the user list?
total=$((total+1))
n=$(ldapsearch -x -LLL -H "ldap://$HOST:$PORT" -b "$BASE" \
      "(objectClass=posixAccount)" uid 2>/dev/null | grep -c "^uid:")
if [ "${n:-0}" -gt 0 ]; then
    echo "[OPEN] user enumeration: filter (objectClass=posixAccount) returned" \
         "$n entries unauthenticated"
    open=$((open+1))
    echo "[INFO] the same read gives group membership: (memberUid=*) on ou=groups"
else
    echo "[OK]   unauthenticated enumeration returned no entries"
fi

# 4. Write-privilege creep: an anonymous or low-priv write attempt must fail.
total=$((total+1))
if ldapadd -x -H "ldap://$HOST:$PORT" -c >/dev/null 2>&1 <<EOF
dn: uid=probe,$BASE
objectClass: inetOrgPerson
cn: probe
sn: probe
EOF
then
    echo "[CRITICAL] anonymous WRITE accepted -- directory integrity is gone"
    open=$((open+1))
else
    echo "[OK]   write probe rejected (insufficient access)"
fi

echo "verdict: $open of $total exposure probes open"
[ "$open" -eq 0 ]
