#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
#
# Track C1 End-to-End Verification with Unmodified Stock FreeBSD Userland:
#   jail(8), jls(8), jexec(8), ifconfig(8) epair+vnet, ping(8), hostname(1), ps(1).

set -eu

echo "=== C1 Step 1: C17 libjail / VNET / epair / jail-descriptor API suite ==="
/mb/c1_jail_test

echo "=== C1 Step 2: Stock FreeBSD jail(8), jls(8), jexec(8), hostname(1), ps(1) ==="
HOST_BEFORE="$(hostname)"
jail -c name=v1 host.hostname=v1.modernbsd path=/ vnet persist

echo "--- jls ---"
jls
echo "--- jls -n ---"
JLS_N="$(jls -n)"
echo "$JLS_N"
case "$JLS_N" in
    *"name=v1"*) ;;
    *) echo "FAIL: jls -n missing name=v1"; exit 1 ;;
esac
case "$JLS_N" in
    *"host.hostname=v1.modernbsd"*) ;;
    *) echo "FAIL: jls -n missing host.hostname=v1.modernbsd"; exit 1 ;;
esac
case "$JLS_N" in
    *"vnet=new"*) ;;
    *) echo "FAIL: jls -n missing vnet=new"; exit 1 ;;
esac

JHOST="$(jexec v1 hostname)"
echo "jexec v1 hostname=$JHOST"
if [ "$JHOST" != "v1.modernbsd" ]; then
    echo "FAIL: expected v1.modernbsd, got $JHOST"
    exit 1
fi

HOST_AFTER="$(hostname)"
if [ "$HOST_AFTER" != "$HOST_BEFORE" ]; then
    echo "FAIL: host hostname changed from $HOST_BEFORE to $HOST_AFTER"
    exit 1
fi

JJAILED="$(jexec v1 sysctl -n security.jail.jailed)"
if [ "$JJAILED" != "1" ]; then
    echo "FAIL: jexec security.jail.jailed=$JJAILED"
    exit 1
fi

echo "--- jexec v1 ps -ax -o pid -o jid -o comm ---"
JPS="$(jexec v1 ps -ax -o pid= -o jid= -o comm=)"
echo "$JPS"
if echo "$JPS" | awk '$1 == 1 { exit 0 } END { exit 1 }'; then
    echo "FAIL: host PID 1 leaked into jail v1 ps output"
    exit 1
fi

echo "=== C1 Step 3: Stock ifconfig(8) epair + vnet + bidirectional ping(8) ==="
EP="$(ifconfig epair create)"
EPB="${EP%a}b"
echo "created epair: $EP <-> $EPB"
ifconfig "$EP" inet 10.77.0.1/24 up
ifconfig "$EPB" vnet v1

echo "--- jexec v1 ifconfig $EPB inet 10.77.0.2/24 up ---"
jexec v1 ifconfig "$EPB" inet 10.77.0.2/24 up
jexec v1 ifconfig -a

echo "--- host -> jail ping -c 3 10.77.0.2 ---"
ping -c 3 10.77.0.2

echo "--- jail -> host ping -c 3 10.77.0.1 ---"
jexec v1 ping -c 3 10.77.0.1

echo "=== C1 Step 4: jail -r v1 + automatic epair return + destroy ==="
jail -r v1
ifconfig "$EPB"
ifconfig "$EP" destroy

REM="$(jls -h jid | tail -n +2 | wc -l | tr -d ' ')"
if [ "$REM" != "0" ]; then
    echo "FAIL: jails remaining after jail -r: $REM"
    jls
    exit 1
fi

echo "=== TRACK_C1_INSPECT_OK ==="
