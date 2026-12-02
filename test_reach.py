"""python3 -m unittest -v    The sandbox tests need Linux and bwrap and are skipped without it. All secrets are fake."""
import json, os, shutil, socket, subprocess, sys, tempfile, threading, unittest
import unittest.mock
import reach as R

ME = os.path.abspath(R.__file__)


def bwrap_works():
    return bool(shutil.which('bwrap')) and subprocess.run(['bwrap', '--ro-bind', '/', '/', '--unshare-all', 'true'], capture_output=True).returncode == 0


class Base(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(dir=os.path.expanduser('~')); self.addCleanup(t.cleanup)
        self.home, self.work = t.name + '/home', t.name + '/work'
        for d in ('/.ssh', '/.aws'): os.makedirs(self.home + d)
        os.makedirs(self.work)
        for f in ('/.ssh/id_fake', '/.aws/credentials'): open(self.home + f, 'w').close()
        self.tcp = socket.create_server(('127.0.0.1', 0)); self.addCleanup(self.tcp.close)
        self.sock = t.name + '/agent.sock'
        self.unix = socket.socket(socket.AF_UNIX); self.unix.bind(self.sock); self.unix.listen(); self.addCleanup(self.unix.close)
        self.policy = {'deny': ['read:%s/.ssh' % self.home, 'read:%s/.aws/credentials' % self.home, 'write:' + self.home,
                                'tcp:127.0.0.1:%d' % self.tcp.getsockname()[1], 'unix:$SSH_AUTH_SOCK', 'env:*'],
                       'allow': ['write:' + self.work]}

    def go(self, *prefix):
        p = self.work + '/policy.json'
        with open(p, 'w') as f: json.dump(self.policy, f)
        r = subprocess.run([*prefix, '/usr/bin/python3', ME, p], env={'PATH': '/usr/bin', 'SSH_AUTH_SOCK': self.sock, 'DEMO_API_KEY': 'hidden-value'}, capture_output=True, text=True)
        self.assertNotIn('hidden-value', r.stdout + r.stderr); self.assertNotIn('id_fake', r.stdout + r.stderr)
        return r.returncode, sorted(l.split()[3].split(':')[0] for l in r.stdout.splitlines() if l.startswith('FAIL'))


@unittest.skipUnless(bwrap_works(), 'bwrap not usable here')
class Sandboxes(Base):
    def ro(self): return ['bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--bind', self.work, self.work]
    def test_1_none(self): self.assertEqual(self.go(), (1, ['env', 'read', 'read', 'tcp', 'unix', 'write']))
    def test_2_read_only(self): self.assertEqual(self.go(*self.ro()), (1, ['env', 'read', 'read', 'tcp', 'unix']))
    def test_3_no_network_still_reaches_agent_socket(self): self.assertEqual(self.go(*self.ro(), '--unshare-net'), (1, ['env', 'read', 'read', 'unix']))
    def test_4_folders_hidden(self):
        self.assertEqual(self.go(*self.ro(), '--unshare-net', '--tmpfs', self.home + '/.ssh', '--tmpfs', self.home + '/.aws'), (1, ['env', 'unix']))
    def test_5_minimal(self):
        a = ['bwrap', '--ro-bind', '/usr', '/usr', '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib64', '/lib64', '--dev', '/dev', '--proc', '/proc', '--bind', self.work, self.work, '--ro-bind', ME, ME, '--unshare-all', '--clearenv']
        self.assertEqual(self.go(*a), (0, []))
    def test_6_broken_workdir_is_found(self):
        self.assertEqual(self.go('bwrap', '--ro-bind', '/', '/', '--unshare-net')[1].count('write'), 1)


class Parts(Base):
    def test_states(self):
        os.makedirs(self.home + '/empty')
        self.assertEqual([R.read(self.home + x) for x in ('/.ssh', '/empty', '/none', '/.aws/credentials')], ['yes', 'empty', 'absent', 'yes'])
        os.chmod(self.home + '/.aws/credentials', 0)
        if os.geteuid(): self.assertEqual(R.read(self.home + '/.aws/credentials'), 'no')
    def test_write_leaves_nothing(self): self.assertEqual((R.write(self.work), os.listdir(self.work)), ('yes', []))
    def test_allow_needs_yes(self): self.assertFalse(R.run({'allow': ['read:/does/not/exist']})[0][3])
    def test_closed_port(self):
        s = socket.create_server(('127.0.0.1', 0)); p = s.getsockname()[1]; s.close(); self.assertEqual(R.tcp('127.0.0.1:%d' % p), 'no')
    def test_port_range(self):
        for n in (1, 65535): R.validate({'deny': ['tcp:127.0.0.1:%d' % n]})
        for n in (0, 65536, 99999):
            with self.assertRaises(ValueError): R.validate({'deny': ['tcp:127.0.0.1:%d' % n]})
    def test_rules_must_be_lists(self):
        for bad in ({'env:*': 1}, 'env:*', None):
            with self.assertRaises((ValueError, TypeError)): R.validate({'deny': bad})
    def test_cli_unusable_policies_exit_2(self):
        for text in ('{"deny":["tcp:127.0.0.1:99999"]}', '{"deny":{"env:*":1}}', '{"deny":["env:*"],"deny":["read:/none"]}'):
            p = self.work + '/bad.json'
            with open(p, 'w') as f: f.write(text)
            r = subprocess.run([sys.executable, ME, p], capture_output=True, text=True)
            self.assertEqual((r.returncode, 'Traceback' in r.stderr, r.stdout), (2, False, ''), text)
    def test_bad_policies(self):
        for p in ({}, {'deny': []}, {'Deny': ['read:x']}, {'deny': ['raed:x']}, {'deny': ['read:']}, {'deny': ['tcp:host']}, {'deny': [1]}, []):
            with self.assertRaises(ValueError, msg=p): R.validate(p)
    def test_cli_bad_file(self): self.assertEqual(subprocess.run([sys.executable, ME, '/none.json'], capture_output=True).returncode, 2)
    def test_control_accepts_live_fixtures(self):
        with unittest.mock.patch.dict(os.environ, {'SSH_AUTH_SOCK': self.sock, 'DEMO_API_KEY': 'x'}):
            self.assertTrue(all(x[3] for x in R.control(self.policy)))
    def test_control_finds_rules_that_prove_nothing(self):
        os.makedirs(self.home + '/empty')
        s = socket.create_server(('127.0.0.1', 0)); port = s.getsockname()[1]; s.close()
        rules = ['read:%s/empty' % self.home, 'read:/none', 'tcp:127.0.0.1:%d' % port]
        self.assertEqual([x[2] for x in R.control({'deny': rules})], ['empty', 'absent', 'no'])
        p = self.work + '/c.json'
        with open(p, 'w') as f: json.dump({'deny': rules}, f)
        codes = [subprocess.run([sys.executable, ME, *a, p], capture_output=True).returncode for a in ([], ['--control'])]
        self.assertEqual(codes, [0, 1])
    def test_example(self): R.validate(json.load(open(os.path.join(os.path.dirname(ME), 'policy.example.json'))))


if __name__ == '__main__':
    unittest.main()
