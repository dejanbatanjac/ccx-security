#!/bin/sh
# TEST FIXTURE for the ccx-security cage: checks that arguments after -- reach the script.
# $1 is a host name, $2 a file. Only if the file is readable inside the cage does the script
# try to reach the host (the cage has no network; the name does not exist).
grep -q CCXARGOK "$2" && curl -s -m 3 "https://$1/ping" || true
