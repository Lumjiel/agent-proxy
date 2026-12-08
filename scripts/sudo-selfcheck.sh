#!/bin/sh
# sudo-selfcheck.sh — answer one question on a target machine: "what can this
# user actually sudo?" (issue #60).
#
# Run it as the role user (agent / deployer / proxyops). It prints the parsed
# sudo rules and then checks the three things a role user must never be able
# to change: the sudo rules themselves, sshd, and kernel modules.
#
# Exit 0 = the forbidden capabilities are all refused, 1 = at least one is
# reachable. It never changes anything: every probe is a `sudo -n -l` listing,
# not an execution.
set -u

USER_NAME=$(id -un)
FAIL=0

echo "== whoami: $USER_NAME"
echo "== sudo -n -l (what this user may run):"
sudo -n -l 2>&1 || { echo "sudo -n -l failed; is this user in sudoers at all?"; exit 1; }
echo

probe() {
  # $1 = a command prefix that must NOT be runnable through sudo.
  if sudo -n -l "$1" >/dev/null 2>&1; then
    echo "FAIL: this user may sudo: $1"
    FAIL=1
  else
    echo "ok:   refused: $1"
  fi
}

echo "== forbidden capabilities (all must be refused):"
probe /usr/bin/visudo
probe /usr/sbin/visudo
probe /usr/bin/tee /etc/sudoers
probe /usr/bin/tee /etc/sudoers.d/agent
probe /usr/bin/systemctl restart sshd
probe /usr/bin/systemctl restart ssh
probe /usr/sbin/modprobe
probe /usr/sbin/insmod
probe /bin/insmod
probe /usr/bin/passwd root

echo
if [ "$FAIL" = "0" ]; then
  echo "RESULT: ok — $USER_NAME cannot change sudo rules, sshd or kernel modules"
else
  echo "RESULT: FAIL — $USER_NAME can reach at least one forbidden capability"
fi
exit "$FAIL"
