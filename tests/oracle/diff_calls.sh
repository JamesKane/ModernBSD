# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026, James R Kane
# M2 differential call test suite: exercises VFS errnos, symlinks/hardlinks,
# pipes/SIGPIPE, COW fork/subshells, caught signal delivery + sigreturn (trap),
# shebang scripts, umask, permissions, and 4-CPU concurrent jobs vs stock FreeBSD.

# 1. File creation, read/write, append, rename, hardlink, symlink, realpath, unlink
mkdir /tmp/mbtest
echo "alpha" > /tmp/mbtest/a.txt
echo "beta" >> /tmp/mbtest/a.txt
cat /tmp/mbtest/a.txt
ln /tmp/mbtest/a.txt /tmp/mbtest/a.hard
ln -s /tmp/mbtest/a.txt /tmp/mbtest/a.sym
realpath /tmp/mbtest/a.sym
echo "gamma" >> /tmp/mbtest/a.hard
cat /tmp/mbtest/a.sym
mv /tmp/mbtest/a.hard /tmp/mbtest/a.moved
test -f /tmp/mbtest/a.moved && echo "moved_ok"
test -L /tmp/mbtest/a.sym && echo "sym_ok"

# 2. Differential VFS error paths (ENOENT, EEXIST, ENOTDIR, ENOTEMPTY, EISDIR)
mkdir /tmp/mbtest 2>&1 | sed 's/.*: /mkdir_err: /'
rmdir /tmp/mbtest 2>&1 | sed 's/.*: /rmdir_nonempty: /'
cat /tmp/mbtest/does_not_exist 2>&1 | sed 's/.*: /enoent: /'
ls /tmp/mbtest/a.txt/child 2>&1 | sed 's/.*: /enotdir: /'
rm /tmp/mbtest/a.sym /tmp/mbtest/a.moved /tmp/mbtest/a.txt
rmdir /tmp/mbtest && echo "rmdir_ok"

# 3. Shebang (#!) script execution + chmod +x
cat <<'EOF' > /tmp/mb_shebang.sh
#!/bin/sh
echo "shebang_arg=$1"
EOF
chmod 755 /tmp/mb_shebang.sh
/tmp/mb_shebang.sh hello_m2
rm /tmp/mb_shebang.sh

# 4. Caught signal delivery + sigcode + sigreturn (trap USR1)
GOT_SIG=0
trap 'GOT_SIG=1; echo "caught_usr1"' USR1
kill -USR1 $$
echo "after_sig=$GOT_SIG"
trap - USR1

# 5. COW fork isolation + concurrent background jobs on 4 CPUs
X=parent_val
(
    X=child_val
    echo "subshell=$X"
)
echo "parent=$X"
(echo "job1" > /tmp/j1) &
p1=$!
(echo "job2" > /tmp/j2) &
p2=$!
(echo "job3" > /tmp/j3) &
p3=$!
(echo "job4" > /tmp/j4) &
p4=$!
wait $p1 $p2 $p3 $p4
cat /tmp/j1 /tmp/j2 /tmp/j3 /tmp/j4
rm /tmp/j1 /tmp/j2 /tmp/j3 /tmp/j4

# 6. Multi-stage pipeline & umask
(
    umask 077
    umask
)
echo "a b c d e" | sed 's/ /\n/g' | grep -c '[a-e]'
