"""The package inventory can pass while its identifiers are wrong."""
import hashlib
from pathlib import Path
import tempfile
import unittest

import benchmark_corpus as corpus
from test_benchmark_corpus import case_for, package


def fixture(family, name, version, collector, purl):
    gold = {'id': 'p', 'name': name, 'version': version, 'declared_origins': []}
    case = case_for([gold], family=family, lifecycle='resolved-declaration')
    case['descriptor'] = {'id': 'example-contract', 'target': {'kind': 'files', 'directory': 'input'}}
    component = package('one', name, version, collector=collector, path='/input/yarn.lock')
    component['purl'] = purl
    return case, {'schemaVersion': '0.1', 'edges': [], 'components': [component]}


def check(case, doc):
    return corpus.score_document(doc, case, check_purls=True)[0]


class PURLTests(unittest.TestCase):
    def test_rootfs_purls_follow_distribution_and_matching_database_record(self):
        inputs = [
            ('deb', 'dpkg-status', 'debian', '12', 'var/lib/dpkg/status',
             'Package: sample\nVersion: 2:1.2-3\nArchitecture: arm64\n', '2:1.2-3', 'arm64'),
            ('deb', 'dpkg-status', 'debian', '12', 'var/lib/dpkg/status',
             'PACKAGE: sample\nversion: 2:1.2-3\nArchitecture: all\n', '2:1.2-3', 'all'),
            ('apk', 'apk-installed', 'alpine', '3.21', 'lib/apk/db/installed',
             'P:sample\nV:1.2-r0\nA:aarch64\n', '1.2-r0', 'aarch64'),
        ]
        for family, collector, vendor, release, database, record, version, arch in inputs:
            with self.subTest(family=family, record=record), tempfile.TemporaryDirectory() as directory:
                purl = f'pkg:{family}/{vendor}/sample@{version}?arch={arch}&distro={vendor}-{release}'
                case, doc = fixture(family, 'sample', version, collector, purl)
                case['home'] = Path(directory)
                case['expected']['populations'][0]['lifecycle'] = 'installed-metadata'
                target = case['descriptor']['target']
                target.update(layout='rootfs', files=[])

                def set_input(path, raw):
                    filename = 'input/' + path
                    file = case['home'] / filename
                    file.parent.mkdir(parents=True, exist_ok=True)
                    data = raw.encode()
                    file.write_bytes(data)
                    target['files'][:] = [r for r in target['files'] if r['path'] != filename]
                    target['files'].append({'path': filename, 'sha256': hashlib.sha256(data).hexdigest()})

                set_input('etc/os-release', f'ID={vendor}\nVERSION_ID="{release}"\n')
                set_input(database, record)
                doc['components'][0]['evidence'][0]['inputPath'] = 'oci:layer!/' + database
                self.assertEqual(check(case, doc)['status'], 'passed')
                doc['components'][0]['purl'] = purl.replace(arch, 'wrong')
                detail = check(case, doc)
                self.assertEqual(detail['metrics']['purls']['differences'][0]['reason'], 'wrong_purl')
                doc['components'][0]['purl'] = purl
                set_input(database, record + '\n' + record.replace(arch, 'amd64'))
                detail = check(case, doc)
                self.assertEqual(detail['metrics']['purls']['differences'][0]['reason'], 'undefined_expectation')

    def test_installed_gem_uses_hashed_spec_platform_without_lock(self):
        for platform in ['ruby', 'arm64-linux']:
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as root:
                suffix = '' if platform == 'ruby' else '-' + platform
                path = f'usr/local/bundle/specifications/lib-1.0{suffix}.gemspec'
                purl = 'pkg:gem/lib@1.0' + ('' if platform == 'ruby' else '?platform=' + platform)
                case, doc = fixture('gem', 'lib', '1.0', 'ruby-installed-gemspec', purl)
                pop = case['expected']['populations'][0]
                pop.update(lifecycle='installed-metadata', evidence=['input/' + path])
                case['evidence'] = {'input/' + path: {'method': 'authored fixture metadata'}}
                case['home'] = Path(root)
                file = case['home'] / 'input' / path
                file.parent.mkdir(parents=True)
                data = f'# stub: lib 1.0 {platform} lib\n'.encode()
                file.write_bytes(data)
                case['descriptor']['target']['files'] = [
                    {'path': 'input/' + path, 'sha256': hashlib.sha256(data).hexdigest()}]
                item = doc['components'][0]
                item['evidence'][0]['inputPath'] = 'oci:layer!/' + path
                self.assertEqual(check(case, doc)['status'], 'passed')
                for wrong in ['', 'pkg:gem/lib@1.0?platform=java']:
                    item['purl'] = wrong
                    self.assertEqual(check(case, doc)['status'], 'mismatch')

    def test_pear_channel_comes_from_registry_path(self):
        for channel, directory in [('pear.php.net', ''), ('pecl.php.net', '.channel.pecl.php.net/'),
                                   ('repo.example.invalid', '.channel.repo.example.invalid/'),
                                   ('repo.example.invalid/stable', '.channel.repo.example.invalid_stable/')]:
            with self.subTest(channel=channel), tempfile.TemporaryDirectory() as directory_root:
                path = 'opt/php/.registry/' + directory + 'tool.reg'
                purl = 'pkg:generic/pear/' + channel + '/Tool@1.0'
                case, doc = fixture('pear', 'Tool', '1.0', 'pear-registry', purl)
                case['expected']['populations'][0]['lifecycle'] = 'installed-metadata'
                case['home'] = Path(directory_root)
                file = case['home'] / 'input' / path
                file.parent.mkdir(parents=True)
                raw = ('a:2:{s:4:"name";s:4:"Tool";s:7:"channel";'
                       f's:{len(channel)}:"{channel}";}}').encode()
                file.write_bytes(raw)
                case['descriptor']['target']['files'] = [
                    {'path': 'input/' + path, 'sha256': hashlib.sha256(raw).hexdigest()}]
                doc['components'][0]['evidence'][0]['inputPath'] = 'oci:layer!/' + path
                self.assertEqual(check(case, doc)['status'], 'passed')
                doc['components'][0]['purl'] = purl.replace(channel, 'wrong.example.invalid')
                self.assertEqual(check(case, doc)['status'], 'mismatch')

    def test_swift_git_suffix_and_declared_location(self):
        import benchmark_faults
        locator = 'https://code.example.invalid/ExampleTeam/QuartzLib.git/'
        purl = ('pkg:swift/code.example.invalid/ExampleTeam/QuartzLib@3.1.0'
                '?vcs_url=git%2Bhttps:%2F%2Fcode.example.invalid%2FExampleTeam%2FQuartzLib.git%2F%40' + 'a'*40)
        case, doc = fixture('swift', 'quartzlib', '3.1.0', 'swiftpm-lock', purl)
        case['expected']['populations'][0]['packages'][0]['declared_origins'] = [
            {'kind': 'vcs', 'url': locator, 'revision': 'a'*40}]
        self.assertEqual(check(case, doc)['status'], 'passed')
        for value in ('', purl.replace('QuartzLib@', 'quartzlib@'), purl.replace('.git%2F', '.git')):
            with self.subTest(value=value):
                doc['components'][0]['purl'] = value
                row = check(case, doc)
                self.assertEqual(row['status'], 'mismatch')
                self.assertEqual(benchmark_faults.failed_metrics({'populations': [row]}), [['records', 'purls']])

    def test_changes_invisible_to_coordinate_scoring(self):
        case, doc = fixture('npm', '@team/lib', '1.0.0', 'yarn-berry', 'pkg:npm/%40team/lib@1.0.0')
        self.assertEqual(check(case, doc)['status'], 'passed')
        for value, reason in [
            ('', 'missing_purl'),
            (None, 'missing_purl'),
            ('pkg:npm/%40team/other@1.0.0', 'wrong_purl'),
            ('pkg:npm/%40team/lib@2.0.0', 'wrong_purl'),
            ('pkg:npm/@team/lib@1.0.0', 'wrong_purl'),
            ('pkg:npm/%40team/lib@1.0.0?repository_url=https:%2F%2Funknown.invalid', 'wrong_purl'),
        ]:
            with self.subTest(value=value):
                doc['components'][0]['purl'] = value
                if value != 'pkg:npm/%40team/other@1.0.0':
                    self.assertEqual(corpus.score_document(doc, case)[0]['status'], 'passed')
                result = check(case, doc)
                self.assertEqual(result['status'], 'mismatch')
                self.assertEqual(result['metrics']['purls']['differences'][0]['reason'], reason)

    def test_pypi_index_and_download_qualifiers(self):
        base = 'pkg:pypi/sample@1.0'
        for kind, url, suffix in [
            ('declared_registry', 'https://pypi.org/simple', ''),
            ('declared_registry', 'https://pypi.python.org/simple/', ''),
            ('declared_registry', 'https://packages.example/simple', '?repository_url=https:%2F%2Fpackages.example%2Fsimple'),
            ('declared_registry', 'https://pypi.org/other', '?repository_url=https:%2F%2Fpypi.org%2Fother'),
            ('download_url', 'https://pypi.org/file.whl', '?download_url=https:%2F%2Fpypi.org%2Ffile.whl'),
        ]:
            with self.subTest(url=url):
                case, doc = fixture('pypi', 'sample', '1.0', 'uv-lock', base + suffix)
                case['expected']['populations'][0]['packages'][0]['declared_origins'] = [{'kind': kind, 'url': url}]
                self.assertEqual(check(case, doc)['status'], 'passed')
                doc['components'][0]['purl'] = base if suffix else base + '?repository_url=https:%2F%2Fpypi.org%2Fsimple'
                self.assertEqual(check(case, doc)['status'], 'mismatch')

    def test_wrong_ecosystem_cannot_remove_owner_from_scoring(self):
        case, doc = fixture('pypi', 'EXAMPLE_Lib', '1.0+cpu', 'pdm-lock', 'pkg:pypi/example-lib@1.0%2Bcpu')
        self.assertEqual(check(case, doc)['status'], 'passed')
        doc['components'][0]['purl'] = 'pkg:npm/example-lib@1.0%2Bcpu'
        diff = check(case, doc)['metrics']['purls']['differences']
        self.assertEqual(diff[0]['reason'], 'wrong_purl')

    def test_same_coordinate_swapped_between_patch_and_registry(self):
        case, doc = fixture('npm', 'leaf', '1.2.3', 'yarn-berry', 'pkg:npm/leaf@1.2.3')
        pop = case['expected']['populations'][0]
        pop['metrics'].append('source_records')
        normal = '/leaf@npm:1.2.3'
        patched = '/leaf@patch:leaf@npm%3A1.2.3#fix.patch'
        pop['source_records'] = [{'input': 'input/yarn.lock', 'pointer': '/0'+key,
                                  'package': 'p', 'declared_origins': []} for key in [normal, patched]]
        first = doc['components'][0]
        first['evidence'][0]['pointer'] = normal
        second = dict(first, id='two', purl='', evidence=[dict(first['evidence'][0], pointer=patched)])
        doc['components'].append(second)
        self.assertEqual(check(case, doc)['status'], 'passed')
        first['purl'], second['purl'] = second['purl'], first['purl']
        self.assertEqual(corpus.score_document(doc, case)[0]['status'], 'passed')
        result = check(case, doc)
        self.assertEqual(result['status'], 'mismatch')
        self.assertEqual([d['reason'] for d in result['metrics']['purls']['differences']],
                         ['missing_purl', 'unexpected_purl'])
        first['purl'], second['purl'] = second['purl'], first['purl']
        doc['components'].pop()
        self.assertEqual(check(case, doc)['metrics']['purls']['differences'][0]['reason'], 'missing_component')
        doc['components'].extend([second, dict(second, id='three')])
        self.assertEqual(check(case, doc)['metrics']['purls']['differences'][0]['reason'], 'duplicate_record')

    def test_repository_qualifier_and_negative_case_in_report(self):
        case, doc = fixture('cargo', 'abc', '1.0.0', 'cargo-lock', 'pkg:cargo/abc@1.0.0')
        case['expected']['populations'][0]['packages'][0]['declared_origins'] = [
            {'kind': 'declared_registry', 'url': 'https://private.invalid/index'}]
        failed = check(case, doc)
        self.assertEqual(failed['status'], 'mismatch')
        doc['components'][0]['purl'] += '?repository_url=https:%2F%2Fprivate.invalid%2Findex'
        self.assertEqual(check(case, doc)['status'], 'passed')
        case, doc = fixture('golang', 'example.org/dep', 'v1.0.0', 'go-vendor', '')
        case['expected']['populations'][0]['replacements'] = [{'package': 'p', 'kind': 'local', 'target': './fork'}]
        negative = check(case, doc)
        self.assertEqual(negative['status'], 'passed')
        doc['components'][0]['purl'] = 'pkg:golang/example.org/dep@v1.0.0'
        self.assertEqual(check(case, doc)['status'], 'mismatch')
        case, doc = fixture('shards', 'unknown', '1.0', 'shards-lock', '')
        skipped = check(case, doc)
        self.assertEqual(skipped['status'], 'mismatch')
        self.assertEqual(skipped['metrics']['purls']['matched'], 0)
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            corpus.write_reports(out, {}, [{'id': 'example', 'category': 'authored-contract',
                                            'status': 'mismatch', 'populations': [failed, negative, skipped]}])
            report = (out/'report.md').read_text()
            self.assertIn('Matched 1/2 PURL assertions', report)
            self.assertIn('wrong_purl', report)
            self.assertIn('Failed for lack of an expectation: 1', report)
            self.assertIn('undefined_expectation', report)

    def test_same_coordinate_must_be_correct_on_each_occurrence(self):
        case, doc = fixture('nuget', 'lib', '1.0.0', 'nuget-lock', 'pkg:nuget/Lib@1.0.0')
        self.assertEqual(check(case, doc)['status'], 'passed')
        doc['components'].append(dict(doc['components'][0], id='two', purl=''))
        self.assertEqual(check(case, doc)['status'], 'mismatch')

    def test_platforms_are_bound_to_their_gemfile_lines(self):
        case, doc = fixture('gem', 'benchmark-core', '1.2.3', 'bundler-lock', '')
        case['descriptor']['id'] = 'bundler-platform-variants-contract'
        case['expected']['populations'][0]['packages'][0]['id'] = 'p1'
        lock = ('GEM\n  remote: https://gems.example.invalid/\n  specs:\n'
                '    benchmark-core (1.2.3-aarch64-linux)\n    benchmark-core (1.2.3-x86_64-linux)\n')
        with tempfile.TemporaryDirectory() as directory:
            case['home'] = Path(directory)
            path = case['home']/'input/Gemfile.lock'
            path.parent.mkdir()
            path.write_text(lock)
            case['descriptor']['target']['files'] = [
                {'path': 'input/Gemfile.lock', 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()}]
            items = doc['components']
            items.append(package('two', 'benchmark-core', '1.2.3', collector='bundler-lock'))
            for i, platform in enumerate(['aarch64-linux', 'x86_64-linux']):
                items[i]['evidence'][0].update(inputPath='/input/Gemfile.lock', line=i+4)
                items[i]['purl'] = ('pkg:gem/benchmark-core@1.2.3?platform=' + platform +
                                    '&repository_url=https:%2F%2Fgems.example.invalid%2F')
            self.assertEqual(check(case, doc)['metrics']['purls']['matched'], 2)
            items[0]['purl'], items[1]['purl'] = items[1]['purl'], items[0]['purl']
            self.assertEqual(check(case, doc)['status'], 'mismatch')

    def test_pinned_git_identifiers_require_the_correct_revision(self):
        revision = '0123456789abcdef0123456789abcdef01234567'
        source = {'kind': 'vcs', 'url': 'https://code.example.invalid/repo', 'revision': revision}
        vcs = '?vcs_url=git%2Bhttps:%2F%2Fcode.example.invalid%2Frepo%40' + revision
        for family, collector, name, version, want in [
            ('shards', 'shards-lock', 'leaf', None, 'pkg:generic/shards/leaf' + vcs),
            ('r', 'renv-lock', 'Leaf', '1.0', 'pkg:generic/r/Leaf@1.0' + vcs),
            ('cocoapods', 'cocoapods-lock', 'Leaf/Kit', '1.0', 'pkg:cocoapods/Leaf@1.0' + vcs + '#Kit'),
        ]:
            with self.subTest(family=family):
                case, doc = fixture(family, name, version, collector, want)
                case['expected']['populations'][0]['packages'][0]['declared_origins'] = [source]
                self.assertEqual(check(case, doc)['metrics']['purls']['matched'], 1)
                for wrong in ['', want.replace(revision, 'a'*40), want.split('?')[0]]:
                    doc['components'][0]['purl'] = wrong
                    self.assertEqual(check(case, doc)['status'], 'mismatch')

    def test_no_distro_from_package_format(self):
        for family, collector, prefix in [('rpm', 'rpm-archive', 'fedora'), ('deb', 'deb-archive', 'debian')]:
            case, doc = fixture(family, 'example', '2:1.2-3', collector, '')
            case['descriptor']['id'] = family + '-artifact-epoch-contract'
            case['expected']['populations'][0]['lifecycle'] = 'artifact'
            self.assertEqual(check(case, doc)['metrics']['purls']['matched'], 1)
            doc['components'][0]['purl'] = f'pkg:{family}/{prefix}/example@2:1.2-3'
            self.assertEqual(check(case, doc)['metrics']['purls']['differences'][0]['reason'], 'unexpected_purl')
