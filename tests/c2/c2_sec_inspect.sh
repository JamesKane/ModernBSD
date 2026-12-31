#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
#
# Track C2 End-to-End Verification with Unmodified Stock FreeBSD Userland:
#   praudit(1), auditreduce(1), getpmac(8), setpmac(8), getfmac(8), setfmac(8),
#   ugidfw(8), mac_seeotheruids + ps(1), and rctl(8).

set -eu

echo "=== C2 Step 1: C17 Audit / MAC / RCTL API & Enforcement Suite ==="
/mb/c2_sec_test

echo "=== C2 Step 2: Stock praudit(1) & auditreduce(1) on ModernBSD BSM Trail ==="
PR_OUT="$(praudit /tmp/c2.trail)"
echo "$PR_OUT" | head -n 20
case "$PR_OUT" in
    *"header,"*"subject,"*"/tmp/c2_audit_target"*"return,success"*"trailer,"*) ;;
    *) echo "FAIL: praudit did not decode expected BSM tokens"; exit 1 ;;
esac

auditreduce -m AUE_OPEN_R /tmp/c2.trail > /tmp/c2_fr.trail
AR_OUT="$(praudit /tmp/c2_fr.trail)"
echo "--- auditreduce -m AUE_OPEN_R ---"
echo "$AR_OUT"
case "$AR_OUT" in
    *"/tmp/c2_audit_target"*) ;;
    *) echo "FAIL: auditreduce -m AUE_OPEN_R did not select open record"; exit 1 ;;
esac
echo "praudit + auditreduce OK"

echo "=== C2 Step 3: Stock getpmac(8), setpmac(8), getfmac(8), setfmac(8) ==="
PM="$(getpmac -l biba)"
echo "getpmac -l biba -> $PM"
if [ "$PM" != "biba/equal" ]; then
    echo "FAIL: unexpected getpmac output: $PM"
    exit 1
fi

touch /tmp/c2_fmac_test
setfmac biba/high /tmp/c2_fmac_test
FM="$(getfmac -l biba /tmp/c2_fmac_test)"
echo "getfmac -> $FM"
case "$FM" in
    *"biba/high"*) ;;
    *) echo "FAIL: unexpected getfmac output: $FM"; exit 1 ;;
esac

SPM="$(setpmac biba/low getpmac -l biba)"
echo "setpmac biba/low getpmac -> $SPM"
if [ "$SPM" != "biba/low" ]; then
    echo "FAIL: unexpected setpmac output: $SPM"
    exit 1
fi

echo "=== C2 Step 4: Stock ugidfw(8) (mac_bsdextended) Enforcement ==="
echo "secret-ugidfw-data" > /tmp/c2_ugidfw_secret
chown 1:1 /tmp/c2_ugidfw_secret
chmod 0644 /tmp/c2_ugidfw_secret

ugidfw add subject uid 65534 object uid 1 type r mode n
ugidfw list

if su -m nobody -c 'cat /tmp/c2_ugidfw_secret' >/dev/null 2>&1; then
    echo "FAIL: ugidfw failed to block nobody reading /tmp/c2_ugidfw_secret"
    ugidfw remove 0 || true
    exit 1
fi
echo "ugidfw blocked nobody read of uid-1 file as expected"

ugidfw remove 0
su -m nobody -c 'cat /tmp/c2_ugidfw_secret' >/dev/null
echo "ugidfw removal restored access OK"

echo "=== C2 Step 5: MAC seeotheruids Process Visibility ==="
sysctl security.mac.seeotheruids.enabled=1
NPS="$(su -m nobody -c 'ps -ax -o pid= -o uid=')"
echo "nobody ps with seeotheruids=1:"
echo "$NPS"
if echo "$NPS" | awk '$1 == 1 { exit 0 } END { exit 1 }'; then
    sysctl security.mac.seeotheruids.enabled=0
    echo "FAIL: PID 1 (uid 0) leaked to nobody under seeotheruids=1"
    exit 1
fi
sysctl security.mac.seeotheruids.enabled=0

echo "=== C2 Step 6: Stock rctl(8) Rule Management & Live Usage ==="
rctl -a "user:65534:openfiles:deny=20"
RL="$(rctl -l "user:65534")"
echo "rctl -l user:65534 -> $RL"
case "$RL" in
    *"user:nobody:openfiles:deny=20"*|*"user:65534:openfiles:deny=20"*) ;;
    *) echo "FAIL: rctl -l missing added rule"; exit 1 ;;
esac

RU="$(rctl -u "user:0")"
echo "rctl -u user:0 (head):"
echo "$RU" | head -n 8
case "$RU" in
    *"openfiles="*) ;;
    *) echo "FAIL: rctl -u missing openfiles="; exit 1 ;;
esac

rctl -r "user:65534"
RREM="$(rctl | wc -l | tr -d ' ')"
if [ "$RREM" != "0" ]; then
    echo "FAIL: rctl rules still present after remove: $RREM"
    rctl
    exit 1
fi

echo "=== TRACK_C2_INSPECT_OK ==="
