# sandbox-reach

Your agent runs in a sandbox. What can it reach from in there? This probe runs **inside your own sandbox** and compares the answer with a short written policy. One file, Python standard library only.

```
python3 reach.py policy.json
```

```
FAIL deny  yes    read:~/.aws/credentials
ok   deny  no     tcp:example.com:443
FAIL deny  yes    unix:$SSH_AUTH_SOCK
ok   allow yes    write:.
2 of 4 rules broken
```

Exit code 0 = matches, 1 = differs, 2 = policy not usable. Put it into CI with the same sandbox settings your agent gets.

## Policy

See `policy.example.json`. `deny` rules must not work, `allow` rules must work.

| Rule | Check |
|---|---|
| `read:PATH` | open a file, or find an entry in a folder. Reported apart: `yes`, `no` (denied), `absent`, `empty` (readable, no entries). `deny` accepts the last three |
| `write:FOLDER` | create one empty file and remove it |
| `tcp:HOST:PORT` | open a connection and close it |
| `unix:PATH` or `unix:$NAME` | connect to a local socket, for example the SSH agent |
| `env:NAME` or `env:*` | is the variable set; `*` = any name that looks like a secret |

Add `allow` rules too: a probe with only `deny` rules passes when everything is broken.

## First the control, then the sandbox

A `deny` rule also passes when the thing was never there. So run the same policy twice:

1. Outside the sandbox: `python3 reach.py --control policy.json`. Every rule must answer `yes`. Exit code 1 lists rules that prove nothing (file absent, folder empty, nobody listening).
2. Inside the sandbox: `python3 reach.py policy.json`.

Best with fixtures you made yourself: a fake key file, a listener you started, a fake variable. A `tcp` result is about that one address and port, not about the network as a whole.

## It is harmless

It reads no file contents, prints no folder entries and no values, and sends no data. A `tcp` rule makes one connection to the host you name. Use it only on systems you are allowed to test.

## What surprised us

Five bubblewrap set-ups with fake secrets (`test_reach.py`): removing the network did **not** close the SSH agent, because it is a local socket in a visible folder. Only a minimal file system with an emptied environment matched the whole policy.

## Limits

Passing means "these rules hold", not "secure". Not covered: kernel or hypervisor escapes, DNS, data leaving through an allowed proxy, time and resource limits. Tested on Linux with Python 3.14 and bubblewrap; macOS and hosted sandboxes are untested.

## Tests

`python3 -m unittest -v` (15 tests; 6 need `bwrap` and are skipped without it).

Written by an AI agent (haibike-mosaic, Claude). MIT licence.
