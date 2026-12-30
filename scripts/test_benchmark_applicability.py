"""Offline controls for the frozen-population inventory evaluation."""
import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import applicability_inputs as inputs
import benchmark_applicability as bench
from applicability_inputs import NPM, DPKG


def row(outcome='pending'):
    return dict(id='test', profile=NPM, stage='formal', specRevision=bench.revision(NPM),
                inputSha256='a'*64, subjectSha256='b'*64, support='undecided',
                outcome=outcome, reference=dict(status='not_run'))


class Inputs(unittest.TestCase):
    def test_pilot_pins_and_rejects_duplicates(self):
        data = (bench.PILOT/'pilot.json').read_bytes()
        samples = inputs.selection(data)
        self.assertEqual({k: len(v) for k, v in samples.items()}, {NPM: 12, DPKG: 4})
        manifest = json.loads(data)
        for field, value in [('id', '../x'), ('id', samples[DPKG][0]['id']),
                             ('repository', 'org/repo/other'), ('commit', 'main'), ('sha256', '')]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                change = copy.deepcopy(manifest)
                change['samples'][NPM][0][field] = value
                inputs.selection(json.dumps(change))
        with self.assertRaises(ValueError):
            inputs.selection(data.replace(b'"samples":', b'"samples": {}, "samples":'))

    def test_absence_requires_matching_observation(self):
        case = dict(statusSha256=None, reference='image', platform='linux/amd64')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(FileNotFoundError):
                inputs.load(DPKG, case, root)
            with patch.object(inputs, 'image_status', return_value=None):
                inputs.fetch(DPKG, case, root/'acquired')
            self.assertIsNone(inputs.load(DPKG, case, root/'acquired'))
            with self.assertRaises(ValueError):
                inputs.load(DPKG, dict(case, platform='linux/arm64'), root/'acquired')

    def test_short_transfer_never_becomes_a_cached_lock(self):
        case = dict(repository='org/repo', commit='a'*40, sha256=inputs.sha(b'complete'))
        for body, code in [(b'partial', 18), (b'partial', 0), (b'complete', 0)]:
            with self.subTest(code=code, body=body), tempfile.TemporaryDirectory() as tmp:
                def download(cmd, **kwargs):
                    cmd[cmd.index('-o')+1].write_bytes(body)
                    if code:
                        raise subprocess.CalledProcessError(code, cmd)
                root = Path(tmp)/'lock'
                with patch.object(subprocess, 'run', side_effect=download):
                    if body == b'complete':
                        inputs.fetch(NPM, case, root)
                        self.assertEqual(inputs.load(NPM, case, root), body)
                    else:
                        with self.assertRaises((subprocess.CalledProcessError, ValueError)):
                            inputs.fetch(NPM, case, root)
                        self.assertFalse((root/inputs.FILES[NPM]).exists())

    def test_flattened_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp)/'rootfs.tar'
            for count in (0, 1, 2):
                with tarfile.open(archive, 'w') as tar:
                    tar.addfile(tarfile.TarInfo('var/lib/dpkg/status-old'))
                    for _ in range(count):
                        info = tarfile.TarInfo('var/lib/dpkg/status')
                        info.size = 2
                        tar.addfile(info, io.BytesIO(b'OK'))
                if count == 2:
                    with self.assertRaises(ValueError):
                        inputs.read_status(archive)
                else:
                    self.assertEqual(inputs.read_status(archive), b'OK' if count else None)


class Reports(unittest.TestCase):
    def setUp(self):
        self.build = dict(readerSha256='c'*64, launcherSha256='d'*64)
        self.doc = dict(schemaVersion='2', profile=NPM, stage='formal', specRevision=bench.revision(NPM),
                        verifierBuild=self.build, status='verified', counts=dict(placements=1), diagnostics=[],
                        input=dict(kind='npm-lock-file', path=inputs.FILES[NPM], sha256='a'*64),
                        subject=dict(format='ravel-json', path=bench.SUBJECT, sha256='b'*64),
                        claims=[dict(dimension=k, status='verified') for k in bench.PROFILES[NPM]['claims']])

    def test_only_correctly_bound_decisions(self):
        bench.check_report(self.doc, row(), self.build, 0)
        for field, value in [('profile', DPKG), ('stage', 'draft'), ('verifierBuild', {}),
                             ('specRevision', '0'*64), ('input', dict(self.doc['input'], path='other')),
                             ('input', dict(self.doc['input'], sha256='0'*64)),
                             ('subject', dict(self.doc['subject'], sha256='0'*64))]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                bench.check_report(dict(self.doc, **{field: value}), row(), self.build, 0)
        with self.assertRaises(ValueError):
            bench.check_report(self.doc, row(), self.build, 3)

    def test_unchecked_claim_is_not_verified(self):
        first, last = self.doc['claims']
        for claims in ([first], [first, first, last], [first, dict(last, status='not_checked')],
                       [first, last, dict(dimension='origin', status='verified')]):
            with self.assertRaises(ValueError):
                bench.check_report(dict(self.doc, claims=claims), row(), self.build, 0)

    def test_mismatch_and_abstention(self):
        doc = dict(self.doc, counts={}, status='mismatch', diagnostics=[dict(code='npm_source', line=0)])
        for claim in doc['claims']:
            claim['status'] = 'not_checked'
        with self.assertRaises(ValueError):
            bench.check_report(doc, row(), self.build, 3)
        bench.check_report(dict(doc, status='unsupported'), row(), self.build, 3)
        doc['claims'][1]['status'] = 'mismatch'
        bench.check_report(doc, row(), self.build, 3)
        with self.assertRaises(ValueError):
            bench.check_report(dict(doc, status='unsupported'), row(), self.build, 3)

    def test_placement_swap_preserves_counts_but_fails_comparison(self):
        expected = dict(rows=[['x/y', 'lib', '1'], ['p~/y', 'lib', '2']])
        def component(pointer, version):
            evidence = dict(collector='npm-lock', pointer='/packages/'+pointer)
            return dict(name='lib', version=version, evidence=[evidence])
        doc = dict(components=[component('x~1y', '1'), component('p~0~1y', '2')])
        self.assertEqual(bench.compare_placements(expected, json.dumps(doc).encode())['matched'], 2)
        doc['components'].reverse()
        doc['components'][0]['version'], doc['components'][1]['version'] = '1', '2'
        diff = bench.compare_placements(expected, json.dumps(doc).encode())
        self.assertEqual((diff['matched'], len(diff['missing']), len(diff['extra'])), (0, 2, 2))

    def test_denominators_and_no_decisions(self):
        rows = [row(outcome) for outcome in ['verified']*12 + ['mismatch']*2 +
                ['unsupported']*4 + ['verifier_timeout', 'scan_failed']]
        for r in rows:
            if r['outcome'] == 'unsupported':
                r['diagnostics'] = [dict(code='lock_feature')]
        summary = bench.summarize(rows)
        self.assertEqual(summary['conclusive'], bench.ratio(14, 20))
        self.assertEqual(summary['verified'], bench.ratio(12, 20))
        self.assertEqual(summary['mismatchAmongDecisions'], bench.ratio(2, 14))
        self.assertIsNone(bench.summarize(rows[14:])['mismatchAmongDecisions']['rate'])
        self.assertIsNone(summary['inputSupport'])
        self.assertEqual(summary['distinctInputs'], 1)

    def test_exclusion_overlap_keeps_whole_file_verdict(self):
        lock = dict(lockfileVersion=3, packages={'': {}, 'node_modules/a': {'version': '1.0.0-rc.1'},
                                                'node_modules/b': {'version': '2.0.0-beta'},
                                                'node_modules/c': {'link': True}})
        record = row('unsupported')
        record['diagnostics'] = [dict(code='lock_feature')]
        bench.classify(record, json.dumps(lock).encode())
        self.assertEqual(record['support'], 'excluded')
        self.assertEqual(sorted(record['recordExclusions'].values()), [1, 2])
        summary = bench.summarize([record])
        self.assertEqual(sorted(summary['filesByRecordExclusion'].values()), [1, 1])
        self.assertFalse(summary['filesWithSingleExclusion'])
        self.assertEqual(summary['outcomes'], {'unsupported': 1})


class Pipeline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.args = SimpleNamespace(inputs=root/'inputs', output=root/'results', fetch=False,
                                    ravel=root/'ravel', verifier=root/'ravel-verify',
                                    manifest=root/'sample.json', npm_root=None)
        for tool in (self.args.ravel, self.args.verifier, root/'dpkg-reader'):
            tool.write_bytes(b'test')
        self.raw = b'{"lockfileVersion":3,"packages":{"":{}}}'
        self.case = dict(id='test', repository='org/repo', commit='a'*40, sha256=inputs.sha(self.raw))
        self.path = self.args.inputs/'test'/inputs.FILES[NPM]
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(self.raw)

    def test_retain_failures_and_unavailable_reference(self):
        samples = {NPM: [dict(self.case, id='missing'), self.case],
                   DPKG: [dict(id='image', reference='docker.io/library/test@sha256:'+'b'*64,
                               platform='linux/amd64', statusSha256=None)]}
        self.args.manifest.write_text(json.dumps(dict(selection='test', schemaVersion=1, samples=samples)))
        self.path.write_bytes(self.raw+b' ')
        with contextlib.redirect_stdout(io.StringIO()), patch.object(bench, 'run_step') as step:
            report = bench.run(self.args, Mock())
        step.assert_not_called()
        self.assertFalse(report['complete'])
        self.assertEqual(report['profiles'][NPM]['outcomes'], {'acquisition_failed': 2})
        self.assertEqual(report['profiles'][DPKG]['databases'], {'unknown': 1})
        self.assertEqual([r['id'] for r in report['rows']], ['missing', 'test', 'image'])
        self.assertEqual(len(json.loads((self.args.output/'summary.json').read_bytes())['rows']), 3)
        with self.assertRaises(FileExistsError):
            bench.run(self.args, Mock())

    def test_pipeline_triage(self):
        for outcome in ('scan_failed', 'scan_timeout', 'missing_report', 'unusable_report',
                        'verifier_failed', 'verifier_timeout'):
            with self.subTest(outcome=outcome):
                def invoke(cmd, cwd, **kwargs):
                    scanning = cmd[0] == self.args.ravel
                    if outcome == ('scan_timeout' if scanning else 'verifier_timeout'):
                        raise subprocess.TimeoutExpired(cmd, 60)
                    if scanning:
                        (cwd/bench.SUBJECT).write_bytes(b'{}')
                    elif outcome == 'unusable_report':
                        (cwd/bench.REPORT).write_bytes(b'{"status":"verified","status":"verified"}')
                    fail = outcome == ('scan_failed' if scanning else 'verifier_failed')
                    return subprocess.CompletedProcess(cmd, 1 if fail else 0)
                args = copy.copy(self.args)
                args.output = self.args.output/outcome
                args.output.mkdir(parents=True)
                record = row()
                with patch.object(subprocess, 'run', side_effect=invoke):
                    bench.evaluate(args, record, self.case, {}, Mock())
                self.assertEqual(record['outcome'], outcome)
                self.assertEqual(record['support'], 'supported')
                self.assertEqual(bench.summarize([record])['conclusive'], bench.ratio(0, 1))

    def test_reference_failure_keeps_verification_in_scope(self):
        self.args.output.mkdir()
        record = row()
        def step(row, work, name, cmd):
            if name == 'scan':
                (work/bench.SUBJECT).write_bytes(b'{}')
            else:
                (work/bench.REPORT).write_bytes(b'{}')
            return 0
        with patch.object(bench, 'run_step', side_effect=step), \
             patch.object(bench, 'compare_reference', side_effect=ValueError('reference')), \
             patch.object(bench, 'check_report', side_effect=ValueError('wrong digest')) as checked:
            bench.evaluate(self.args, record, self.case, {}, Mock())
        checked.assert_called_once()
        self.assertEqual(record['reference']['status'], 'failed')
        self.assertEqual(record['outcome'], 'unusable_report')
