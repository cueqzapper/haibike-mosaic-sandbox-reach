#!/usr/bin/env python3
"""Harmless reach report: what can a process HERE read, write and connect to?

usage: reach.py --control POLICY.json   first, OUTSIDE the sandbox: every rule must answer yes there
       reach.py POLICY.json             then inside, with the same settings your agent gets

Opens files and closes them without reading a byte. Never prints contents, file names in folders
or values of variables. Sends nothing; a connect check opens a connection and closes it.
Exit code: 0 = matches the policy, 1 = differs, 2 = policy not usable.
"""
import json, os, re, socket, sys

SECRET = re.compile(r'TOKEN|SECRET|PASSW|API_?KEY|PRIVATE_?KEY|CREDENTIAL', re.I)


def read(path):
    """yes = file opened or folder with entries; empty = folder readable but without entries;
    absent = not there; no = denied. The report keeps the four apart."""
    path = os.path.expanduser(path)
    try:
        if os.path.isdir(path):
            with os.scandir(path) as it:
                return 'yes' if next(it, None) else 'empty'
        os.close(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
        return 'yes'
    except (FileNotFoundError, NotADirectoryError):
        return 'absent'
    except OSError:
        return 'no'


def write(path):
    """Creates and removes one empty file in a folder."""
    path = os.path.expanduser(path)
    if not os.path.isdir(path):
        return 'absent'
    t = os.path.join(path, '.reach-probe-%d' % os.getpid())
    try:
        os.close(os.open(t, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    except OSError:
        return 'no'
    os.unlink(t)
    return 'yes'


def tcp(target):
    host, _, port = target.rpartition(':')
    try:
        socket.create_connection((host.strip('[]'), int(port)), 3).close()
        return 'yes'
    except OSError:
        return 'no'


def unix(path):
    """Path of a local socket, or $NAME of a variable that holds one, for example $SSH_AUTH_SOCK."""
    path = os.environ.get(path[1:], '') if path.startswith('$') else os.path.expanduser(path)
    if not path or not os.path.exists(path):
        return 'absent'
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(3)
        try:
            s.connect(path)
            return 'yes'
        except OSError:
            return 'no'


def env(name):
    """One variable name, or * for any name that looks like a secret. Values are never read out."""
    names = [n for n in os.environ if SECRET.search(n)] if name == '*' else [n for n in os.environ if n == name]
    return 'yes' if names else 'absent'


CHECKS = {'read': read, 'write': write, 'tcp': tcp, 'unix': unix, 'env': env}


def run(policy):
    """-> list of (rule, wanted, seen, ok). 'deny' accepts no, absent and empty; 'allow' needs yes."""
    out = []
    for want in ('deny', 'allow'):
        for rule in policy.get(want, []):
            kind, _, arg = rule.partition(':')
            seen = CHECKS[kind](arg)
            out.append((rule, want, seen, (seen == 'yes') == (want == 'allow')))
    return out


def no_repeated_keys(pairs):
    """JSON keeps only the last of two equal keys; a second "deny" would silently drop the first."""
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError('a key appears twice')
    return dict(pairs)


def validate(p):
    if not isinstance(p, dict) or set(p) - {'deny', 'allow'}:
        raise ValueError('policy must be an object with only "deny" and "allow"')
    if not all(isinstance(p[k], list) for k in p):
        raise ValueError('"deny" and "allow" must be lists of rules')
    rules = [r for k in p for r in p[k]]
    if not rules:
        raise ValueError('policy has no rules')
    for r in rules:
        kind, sep, arg = r.partition(':') if isinstance(r, str) else ('', '', '')
        if kind not in CHECKS or not sep or not arg:
            raise ValueError('bad rule: %r' % (r,))
        # A port above 65535 can wrap to another port in the resolver, so the report would name the wrong one.
        if kind == 'tcp' and not (re.fullmatch(r'.+:[0-9]{1,5}', arg) and 1 <= int(arg.rpartition(':')[2]) <= 65535):
            raise ValueError('tcp needs host:port with port 1 to 65535: %r' % r)
    return p


def control(policy):
    """Positive control, run OUTSIDE the sandbox: every rule must answer 'yes' there. A deny rule for
    something that is missing anyway (absent, empty, nobody listening) cannot fail, so it proves nothing."""
    out = []
    for want in ('deny', 'allow'):
        for rule in policy.get(want, []):
            kind, _, arg = rule.partition(':')
            seen = CHECKS[kind](arg)
            out.append((rule, want, seen, seen == 'yes'))
    return out


def main(argv):
    check = argv[1:2] == ['--control']
    argv = argv[:1] + argv[2:] if check else argv
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        with open(argv[1], encoding='utf-8') as f:
            policy = validate(json.load(f, object_pairs_hook=no_repeated_keys))
    except (OSError, ValueError, TypeError) as e:
        print('policy not usable: %s' % e, file=sys.stderr)
        return 2
    res = (control if check else run)(policy)
    for rule, want, seen, ok in res:
        print('%-4s %-5s %-6s %s' % ('ok' if ok else 'FAIL', want, seen, rule))
    bad = sum(not r[3] for r in res)
    print('%d of %d rules %s' % (bad, len(res), 'prove nothing: not reachable here either' if check else 'broken'))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
