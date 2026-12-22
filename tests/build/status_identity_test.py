#!/usr/bin/env python3
"""Exercise build identity in real Git histories, worktrees and source archives."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2]


def run(*args, cwd=None):
    return subprocess.check_output(args, cwd=cwd, text=True, stderr=subprocess.STDOUT).strip()


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / 'source'
        self.repo.mkdir()
        run('git', 'init', '-q', cwd=self.repo)
        run('git', 'config', 'user.name', 'Build test', cwd=self.repo)
        run('git', 'config', 'user.email', 'build@example.invalid', cwd=self.repo)
        template = self.repo / 'src/service/status_build_info.hpp.in'
        template.parent.mkdir(parents=True)
        shutil.copy(SOURCE / 'src/service/status_build_info.hpp.in', template)
        self.commit()

    def commit(self):
        run('git', 'add', '.', cwd=self.repo)
        run('git', 'commit', '-qm', 'fixture', '--allow-empty', cwd=self.repo)

    def identity(self, source=None, config='Release'):
        output = self.root / 'generated.hpp'
        run('cmake', f'-DSOURCE_DIR={source or self.repo}', f'-DOUTPUT_FILE={output}',
            f'-DBUILD_CONFIG={config}', '-P', str(SOURCE / 'cmake/StatusVersion.cmake'))
        return dict(re.findall(r'char (\w+)\[\] = "([^"]*)";', output.read_text()))

    def test_exact_and_distance_and_mod(self):
        run('git', 'tag', '0.9.50.0', cwd=self.repo)
        self.assertEqual(self.identity()['smithproxy_version'], '0.9.50.0')
        self.commit()
        self.assertEqual(self.identity()['smithproxy_version'], '0.9.50.0+1')
        template = self.repo / 'src/service/status_build_info.hpp.in'
        template.write_text(template.read_text() + '// edited\n')
        self.assertEqual(self.identity()['smithproxy_version'], '0.9.50.0+1-mod')

    def test_dirty_exact_tag(self):
        run('git', 'tag', 'v1.2.3', cwd=self.repo)
        template = self.repo / 'src/service/status_build_info.hpp.in'
        template.write_text(template.read_text() + '// edited\n')
        self.assertEqual(self.identity()['smithproxy_version'], 'v1.2.3-mod')

    def test_missing_tags_still_identifies_commit(self):
        info = self.identity()
        self.assertEqual(info['smithproxy_version'], 'unknown')
        self.assertEqual(info['smithproxy_commit'], run('git', 'rev-parse', '--short=8', 'HEAD', cwd=self.repo))
        self.assertEqual(info['socle_commit'], 'unknown')

    def test_nonrelease_tags_are_ignored(self):
        run('git', 'tag', '1.2.3', cwd=self.repo)
        self.commit()
        run('git', 'tag', 'custom-label', cwd=self.repo)
        self.assertEqual(self.identity()['smithproxy_version'], '1.2.3+1')

    def test_unreachable_release_is_ignored(self):
        run('git', 'tag', '1.2.3', cwd=self.repo)
        original = run('git', 'rev-parse', 'HEAD', cwd=self.repo)
        self.commit()
        run('git', 'tag', '9.9.9', cwd=self.repo)
        run('git', 'checkout', '--detach', original, cwd=self.repo)
        self.assertEqual(self.identity()['smithproxy_version'], '1.2.3')

    def test_new_tag_refreshes_without_configure(self):
        self.assertEqual(self.identity()['smithproxy_version'], 'unknown')
        run('git', 'tag', '1.2.3', cwd=self.repo)
        self.assertEqual(self.identity()['smithproxy_version'], '1.2.3')
        self.assertEqual(self.identity(config='Debug'), self.identity(config='Release'))

    def test_worktree(self):
        run('git', 'tag', '1.2.3', cwd=self.repo)
        worktree = self.root / 'worktree'
        run('git', 'worktree', 'add', '--detach', str(worktree), 'HEAD', cwd=self.repo)
        self.assertEqual(self.identity(worktree)['smithproxy_version'], '1.2.3')

    def test_export_preserves_identity_but_checkout_ignores_snapshot(self):
        run('git', 'tag', '0.9.52.0', cwd=self.repo)
        expected = self.identity()
        snapshot = self.repo / 'cmake/status_build_info.snapshot.hpp'
        snapshot.parent.mkdir()
        shutil.copy(self.root / 'generated.hpp', snapshot)

        archive = self.root / 'export'
        shutil.copytree(self.repo, archive, ignore=shutil.ignore_patterns('.git'))
        self.commit()
        self.assertNotEqual(self.identity()['smithproxy_commit'], expected['smithproxy_commit'])
        self.assertEqual(self.identity(archive), expected)
        self.assertEqual(self.identity(archive, 'Debug'), expected)

    def test_archive_does_not_inherit_parent_identity(self):
        run('git', 'tag', '1.2.3', cwd=self.repo)
        archive = self.repo / 'archive'
        (archive / 'src/service').mkdir(parents=True)
        shutil.copy(self.repo / 'src/service/status_build_info.hpp.in', archive / 'src/service')
        info = self.identity(archive)
        self.assertEqual(info['smithproxy_version'], 'unknown')
        self.assertEqual(info['smithproxy_commit'], 'unknown')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--suite', choices=['identity'], default='identity')
    parser.parse_args()
    unittest.main(argv=['status_identity_test'])
