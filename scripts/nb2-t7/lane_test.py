"""Isolated launcher regressions. Run with python3 scripts/nb2-t7/lane_test.py."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

SCRIPTS = Path(__file__).resolve().parent
CHILD = """#!/usr/bin/env bash
trap 'echo child-term >>"$TRACE"; while [[ ! -e "$ALLOW_EXIT" ]]; do sleep .05; done
      echo child-exit >>"$TRACE"; exit 0' TERM
echo child-ready >>"$TRACE"
while :; do sleep .05; done
"""


class SealSpacingTests(unittest.TestCase):
    def test_lane_spacing_follows_the_certified_block_interval(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('seal_spacing', SCRIPTS / 'seal_spacing.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for interval, spacing in ((None, 0), ('0s', 0), ('999ms', 0), ('1s', 11), ('1000ms', 11), ('1.5s', 11), ('1m', 11)):
            params = {} if interval is None else {'min_certified_block_interval': interval}
            self.assertEqual(module.spacing({'partitionParams': params}), spacing, interval)
        self.assertEqual(module.spacing({'partitionParams': None}), 0)
        with self.assertRaises(ValueError):
            module.spacing({'partitionParams': {'min_certified_block_interval': '1 s'}})


class LaneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for path in ('bin', 'build', 'scripts/ci', 'scripts/nb2-t7', 'deploy/testnet', 'plugin/node_modules/.bin'):
            (self.root / path).mkdir(parents=True)
        self.env = dict(os.environ, PATH=f"{self.root / 'bin'}:{os.environ['PATH']}",
                        TRACE=str(self.root / 'trace'), ALLOW_EXIT=str(self.root / 'allow-exit'),
                        NB2_OUT=str(self.root / 'output'), NB2_CONTRACTS=str(self.root / 'contracts'),
                        NB2_PLUGIN=str(self.root / 'plugin'), AGG_BIN=str(self.root / 'agg'),
                        NB2_PLUGIN_SOURCE=str(self.root / 'plugin'),
                        URETH_BIN=str(self.root / 'bin/ureth'), UTB_VERIFIER=str(self.root / 'bin/utb'),
                        NB2_URETH_SOURCE=str(self.root / 'ureth'), NB2_LANE_SLOT='0',
                        NB2_STOP_GRACE_SECONDS='2', CHILD_PID=str(self.root / 'child-pid'), NB2_SEAL_SPACING='0')
        for name in ('run.sh', 'drive.sh', 'shutdown.sh', 'driver.ts', 'offer.ts', 'receipt.ts', 'seal_spacing.py'):
            shutil.copy(SCRIPTS / name, self.root / 'scripts/nb2-t7')
        # the lane reads whether MongoDB is gone through the docker guard (bft-core#1623), so the fixture runs the real module against the
        # stubbed docker below, as the checkout would
        for name in ('docker_guard.py', 'compose_guard.py'):
            shutil.copy(SCRIPTS.parents[1] / 'deploy/testnet' / name, self.root / 'deploy/testnet' / name)
        for name in ('build/ubft', 'build/utb-evidence', 'agg', 'bin/utb', 'bin/cast'):
            self.executable(name, '#!/bin/sh\nexit 0\n')
        self.executable('bin/git', '''#!/bin/sh
case "$*" in
  *rev-parse*^2) test "${SINGLE_PARENT:-0}" = 0 ;;
  merge-base*) test "${WRONG_BASE:-0}" = 0 ;;
  *ureth*rev-parse*) echo "${URETH_HEAD:-pinned}" ;;
  *rev-parse*) echo pinned ;;
esac
''')
        self.executable('bin/go', "#!/bin/sh\nprintf 'vcs.revision=pinned\\nvcs.modified=false\\n'\n")
        self.executable('bin/ureth', '#!/bin/sh\necho "Commit SHA: pinned"\n')
        (self.root / 'scripts/nb2-t7/qualification-pins.json').write_text(json.dumps(
            dict(contracts='pinned', plugin='pinned', aggregator='pinned', ureth='pinned')))

    def executable(self, name, script):
        path = self.root / name
        path.write_text(script)
        path.chmod(0o755)

    def wait_trace(self, line, child):
        trace = self.root / 'trace'
        for _ in range(100):
            if trace.exists() and line in trace.read_text().splitlines():
                return
            if child.poll() is not None:
                self.fail(f'launcher exited while waiting for {line}: {child.communicate()[0]}')
            time.sleep(.05)
        self.fail(f'did not observe {line}')

    def interrupt_twice(self, script, *args, allow_exit=True, status=143):
        with subprocess.Popen(['bash', f'scripts/nb2-t7/{script}', *args], cwd=self.root, env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              start_new_session=True) as child:
            try:
                self.wait_trace('child-ready', child)
                child.send_signal(signal.SIGTERM)
                self.wait_trace('child-term', child)
                child.send_signal(signal.SIGHUP)
                child.send_signal(signal.SIGINT)
                if allow_exit:
                    (self.root / 'allow-exit').touch()
                output, _ = child.communicate(timeout=6)
                self.assertEqual(child.returncode, status, output)
                if not allow_exit:
                    self.assertIn('shutdown deadline reached', output)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
        return (self.root / 'trace').read_text().splitlines()

    def stub_launcher_services(self):
        self.executable('scripts/ci/mongo-up.sh', '''#!/bin/sh
if [ "$1" = down ] && [ -f "$CHILD_PID" ]; then
  state=$(ps -o stat= -p "$(cat "$CHILD_PID")")
  case "$state" in ''|Z*) ;; *) echo child-live-at-mongo-down >>"$TRACE"; exit 1;; esac
fi
echo "mongo-$1" >>"$TRACE"
''')
        # docker as the guard reads it: one `inspect --format` of the container, absent unless the test says it is still there
        self.executable('bin/docker', '''#!/bin/sh
if [ "${MONGO_RUNNING:-0}" = 1 ]; then printf 'mongo-id\\t{}\n'; exit 0; fi
printf 'Error: No such object: %s\\n' "$CI_MONGO_NAME" >&2
exit 1
''')
        self.executable('scripts/nb2-t7/build-plugin.sh', '''#!/bin/sh
mkdir -p "$3/packages/native-bridge-plugin/lib"
touch "$3/packages/native-bridge-plugin/lib/index.js"
''')

    def test_refuses_single_parent_bft_checkout_before_creating_evidence(self):
        run = subprocess.run(['bash', 'scripts/nb2-t7/run.sh'], cwd=self.root,
                             env={**self.env, 'SINGLE_PARENT': '1'}, capture_output=True, text=True)
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertIn('requires a BFT merge commit', run.stderr)
        self.assertFalse((self.root / 'output').exists())

    def test_explicit_campaign_pins_reach_the_driver(self):
        historical = self.root / 'scripts/nb2-t7/qualification-pins.json'
        pins = json.loads(historical.read_text())
        campaign = self.root / 'campaign.json'
        campaign.write_text(json.dumps({**pins, 'bft': 'pinned', 'artifactKeccak': {'marker': 'campaign'}}))
        historical.write_text(json.dumps({**pins, 'plugin': 'historical'}))
        self.stub_launcher_services()
        self.executable('scripts/reth-paired-devnet.sh', '''#!/bin/sh
test "$BFT_SOURCE_COMMIT" = pinned &&
test "$UTB_LANE" = 0 &&
test "$VR_CONTRACTS" = "$NB2_CONTRACTS" &&
test "$NB2_PLUGIN_SOURCE" != "$NB2_PLUGIN" &&
test "$(jq -r .artifactKeccak.marker "$NB2_OUT/pins.json")" = campaign
''')
        self.executable('scripts/lane-slot.sh', '''#!/bin/sh
if [ "$1" = acquire ]; then
    while [ "$1" != --token ]; do shift; done
    printf '0 %s\n' "$2"
fi
''')
        env = {**self.env, 'NB2_PINS': str(campaign), 'VR_LANE': '1'}
        for overrides, diagnostic in (
                ({'URETH_HEAD': 'historical'}, 'clean ureth checkout'),
                ({'WRONG_BASE': '1'}, 'must contain the selected BFT release')):
            with self.subTest(diagnostic=diagnostic):
                run = subprocess.run(['bash', 'scripts/nb2-t7/run.sh'], cwd=self.root,
                                     env={**env, **overrides}, capture_output=True, text=True, timeout=5)
                self.assertEqual(run.returncode, 2, run.stderr)
                self.assertIn(diagnostic, run.stderr)
                self.assertFalse((self.root / 'output').exists())
        run = subprocess.run(['bash', 'scripts/nb2-t7/run.sh'], cwd=self.root,
                             env=env, capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode, 0, run.stderr)

    def test_refuses_admission_without_the_erc20_workload(self):
        run = subprocess.run(['bash', 'scripts/nb2-t7/run.sh'], cwd=self.root,
                             env={**self.env, 'NB2_ERC20_ADMISSION': '1', 'NB2_QUALIFY_ERC20': '0'},
                             capture_output=True, text=True, timeout=5)
        self.assertEqual(run.returncode, 2, run.stderr)
        self.assertIn('requires NB2_QUALIFY_ERC20=1', run.stderr)
        self.assertFalse((self.root / 'output').exists())

    def test_erc20_admission_requires_the_clean_plugin_merge(self):
        pins = SCRIPTS / 'qualification-pins.json'
        merge = 'f38ef9b2f7e4042ba742198f989764d7cc0c69b0'
        tip = '33f6d7f262eca8bd82f9877f152e2e815df1faf8'
        qualification = '43c4535deccee68f45a2400848ec9b28dbec9999'
        oracle = json.loads(pins.read_text())['erc20Oracle']
        (self.root / 'oracle/nb2ref').mkdir(parents=True)
        (self.root / 'oracle/nb2ref/erc20_vectors_test.go').touch()
        self.executable('bin/git', '''#!/bin/sh
checkout=$2
shift 2
case "$1" in
  rev-parse)
    case "$checkout" in
      contracts) echo de62921f10be506f3cd7a559ae8541bcb644d0f4 ;;
      plugin) echo "$PLUGIN_HEAD" ;;
      oracle) echo "$NB2_ERC20_ORACLE_REV" ;;
      *) exit 1 ;;
    esac ;;
  rev-list) printf '%s %s\n' "$PLUGIN_HEAD" "$PLUGIN_PARENTS" ;;
  status)
    if [ "$checkout" = plugin ]; then
      case "$PLUGIN_STATUS:$3" in
        '?? '*:--untracked-files=no) ;;
        *) printf '%s\n' "$PLUGIN_STATUS" ;;
      esac
    fi ;;
  archive) tar -cf - -T /dev/null ;;
  ls-tree) ;;
  *) exit 1 ;;
esac
''')
        self.executable('bin/forge', '#!/bin/sh\necho "build $NB2_ERC20_PLUGIN_REV"\nexit 42\n')
        env = {**self.env, 'NB2_ERC20_ADMISSION': '1', 'NB2_ERC20_PLUGIN_REV': '',
               'NB2_ERC20_CONTRACTS': 'contracts', 'NB2_ERC20_PLUGIN': 'plugin',
               'NB2_ERC20_ORACLE_SOURCE': 'oracle', 'NB2_ERC20_ORACLE_REV': oracle,
               'PLUGIN_HEAD': merge, 'PLUGIN_PARENTS': 'base tip', 'PLUGIN_STATUS': ''}
        cases = (
            ('default', {}, 42, f'build {merge}'),
            ('explicit merge', {'NB2_ERC20_PLUGIN_REV': merge}, 42, f'build {merge}'),
            ('declared PR tip', {'NB2_ERC20_PLUGIN_REV': tip, 'PLUGIN_HEAD': tip}, 2, 'requires plug-ins #101 merge'),
            ('checked-out PR tip', {'PLUGIN_HEAD': tip}, 2, 'checkout must be at'),
            ('other declared merge', {'NB2_ERC20_PLUGIN_REV': qualification, 'PLUGIN_HEAD': qualification},
             2, 'requires plug-ins #101 merge'),
            ('single parent', {'PLUGIN_PARENTS': 'base'}, 2, 'requires a two-parent'),
            ('three parents', {'PLUGIN_PARENTS': 'base tip other'}, 2, 'requires a two-parent'),
            ('tracked changes', {'PLUGIN_STATUS': ' M tracked'}, 2, 'checkout must be clean'),
            ('untracked file', {'PLUGIN_STATUS': '?? untracked'}, 2, 'checkout must be clean'),
            ('usual qualification', {'NB2_ERC20_ADMISSION': '0', 'PLUGIN_HEAD': qualification},
             42, f'build {qualification}'),
        )
        for label, changes, status, message in cases:
            with self.subTest(label):
                run = subprocess.run(
                    ['bash', '-euo', 'pipefail', '-c', 'pins=$1; plugin_build=build; source "$2"',
                     'erc20-prebuild', pins, SCRIPTS / 'erc20-build.sh'],
                    cwd=self.root, env=env | changes, capture_output=True, text=True, timeout=5)
                self.assertEqual(run.returncode, status, run.stdout + run.stderr)
                self.assertIn(message, run.stdout + run.stderr)
        for layout, status in (('oracle/other', 1), ('oracle/reference/nativebridge', 42)):   # where the campaign's oracle keeps the reference
            with self.subTest(layout):
                (self.root / layout).parent.mkdir(exist_ok=True)
                shutil.move(next((self.root / 'oracle').rglob('erc20_vectors_test.go')).parent, self.root / layout)
                run = subprocess.run(
                    ['bash', '-euo', 'pipefail', '-c', 'pins=$1; plugin_build=build; source "$2"',
                     'erc20-prebuild', pins, SCRIPTS / 'erc20-build.sh'],
                    cwd=self.root, env=env, capture_output=True, text=True, timeout=5)
                self.assertEqual(run.returncode, status, run.stdout + run.stderr)

    def test_wait_continues_after_a_lock_handoff(self):
        self.stub_launcher_services()
        self.env.update(NB2_LANE_SLOT='wait', LANE_LOCK_DIR=str(self.root / 'locks'))
        self.executable('scripts/reth-paired-devnet.sh', '#!/bin/sh\necho "lane-$LANE_SLOT" >>"$TRACE"\n')
        self.executable('scripts/lane-slot.sh', '''#!/bin/sh
case "$1:${9:-}" in
  acquire:0) echo handoff >>"$TRACE"; exit 75;;
  acquire:2) echo "2 $7";;
  release:) echo release >>"$TRACE";;
  *) exit 1;;
esac
''')
        result = subprocess.run(['bash', 'scripts/nb2-t7/run.sh'], cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / 'trace').read_text().splitlines(),
                         ['handoff', 'mongo-up', 'lane-2', 'mongo-down', 'release'])

    def test_docker_mongo_name_is_unique_to_the_failed_claim(self):
        self.stub_launcher_services()
        self.executable('scripts/ci/mongo-up.sh', '''#!/bin/sh
echo "$1:$CI_MONGO_NAME" >>"$TRACE"
test "$1" = down || exit 42
''')
        self.executable('scripts/lane-slot.sh', '''#!/bin/sh
case "$1" in
  acquire) echo "$7" >>"$TRACE"; echo "$9 $7";;
  release) echo release >>"$TRACE";;
esac
''')
        for slot in (0, 2):
            result = subprocess.run(['bash', 'scripts/nb2-t7/run.sh'], cwd=self.root,
                                    env={**self.env, 'NB2_LANE_SLOT': str(slot),
                                         'NB2_OUT': str(self.root / f'output-{slot}')},
                                    # Only a guard against a hung subprocess; this test checks the claim name, not how long it takes.
                                    capture_output=True, text=True, timeout=300)
            self.assertEqual(result.returncode, 42, result.stderr)
        first, up0, down0, release0, second, up2, down2, release2 = (
            self.root / 'trace').read_text().splitlines()
        self.assertNotEqual(first, second)
        self.assertEqual((up0, down0, release0), (f'up:nb2-t7-{first}', f'down:nb2-t7-{first}', 'release'))
        self.assertEqual((up2, down2, release2), (f'up:nb2-t7-{second}', f'down:nb2-t7-{second}', 'release'))

    def stub_stalled_lane(self, script=CHILD):
        self.stub_launcher_services()
        self.executable('scripts/reth-paired-devnet.sh', script)
        self.executable('scripts/lane-slot.sh', '''#!/bin/sh
case "$1" in
  acquire) test "$6" = --token && test -n "$7" && test "$8 $9" = "--slot 0" || exit 1
           printf '%s\\n' "$7" > acquired-token
           echo "0 $7";;
  release) test "$*" = "release --owner nb2-t7 --token $(cat acquired-token)" || exit 1
           echo release-our-token >>"$TRACE"
           if [ -n "${RELEASE_FAILURE:-}" ]; then exit "$RELEASE_FAILURE"; fi
           rm acquired-token;;
esac
''')

    def test_repeated_signals_keep_lane_cleanup_order_and_token(self):
        self.stub_stalled_lane()
        self.assertEqual(self.interrupt_twice('run.sh'), [
            'mongo-up', 'child-ready', 'child-term', 'child-exit', 'mongo-down', 'release-our-token'])
        self.assertEqual(list((self.root / 'output').glob('.plugin.*')), [])

    def test_stalled_lane_and_its_descendant_are_killed_before_mongo_and_release(self):
        self.stub_stalled_lane(CHILD.replace('echo child-ready', '''bash -c '
trap "" TERM HUP INT
printf "%s\\n" "$$" >"$CHILD_PID"
while :; do sleep .05; done
' &
while [ ! -s "$CHILD_PID" ]; do sleep .05; done
echo child-ready'''))
        self.assertEqual(self.interrupt_twice('run.sh', allow_exit=False), [
            'mongo-up', 'child-ready', 'child-term', 'mongo-down', 'release-our-token'])

    def test_mongo_still_running_keeps_our_claim(self):
        self.stub_stalled_lane()
        self.env['MONGO_RUNNING'] = '1'
        self.assertEqual(self.interrupt_twice('run.sh', status=1), [
            'mongo-up', 'child-ready', 'child-term', 'child-exit', 'mongo-down'])

    def test_failed_release_returns_nonzero_and_reports_our_claim(self):
        self.stub_stalled_lane('#!/bin/sh\necho lane-exit >>"$TRACE"\n')
        run = subprocess.run(['bash', 'scripts/nb2-t7/run.sh'], cwd=self.root,
                             env={**self.env, 'RELEASE_FAILURE': '23'}, capture_output=True, text=True,
                             start_new_session=True, timeout=15)
        self.assertEqual(run.returncode, 23, run.stderr)
        token = (self.root / 'acquired-token').read_text().strip()
        self.assertIn(f'slot 0 claim (owner nb2-t7, token {token})', run.stderr)
        self.assertEqual((self.root / 'trace').read_text().splitlines(), [
            'mongo-up', 'lane-exit', 'mongo-down', 'release-our-token'])
        self.assertEqual(list((self.root / 'output').glob('.plugin.*')), [])

    @unittest.skipUnless(shutil.which('flock'), 'real slot acquisition requires flock')
    def test_interrupt_during_slot_acquisition_releases_claim_before_mongo(self):
        self.stub_launcher_services()
        self.executable('scripts/reth-paired-devnet.sh', '#!/bin/sh\necho lane-started >>"$TRACE"\n')
        (self.root / 'scripts/lib').mkdir()
        for path in ('lane-slot.sh', 'lib/lane-slot.sh'):
            shutil.copy(SCRIPTS.parent / path, self.root / 'scripts' / path)
        locks = self.root / 'locks'
        self.env.update(LANE_LOCK_DIR=str(locks), LANE_SLOT_TEST_STALL='wait-for-test', LANE_SLOT='3')
        self.executable('bin/sleep', '''#!/bin/sh
if [ "$1" != wait-for-test ]; then exec /bin/sleep "$@"; fi
echo acquire-stalled >>"$TRACE"
while [ ! -e "$ALLOW_EXIT" ]; do /bin/sleep .05; done
''')
        with subprocess.Popen(['bash', 'scripts/nb2-t7/run.sh'], cwd=self.root, env=self.env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                              start_new_session=True) as child:
            try:
                self.wait_trace('acquire-stalled', child)
                self.assertEqual(len(list(locks.glob('slot-0.txt.tmp.*'))), 1)
                self.assertFalse((locks / 'slot-0.txt').exists())
                self.assertEqual(len(list((self.root / 'output').glob('.plugin.*'))), 1)
                child.send_signal(signal.SIGTERM)
                (self.root / 'allow-exit').touch()
                output, _ = child.communicate(timeout=5)
                self.assertEqual(child.returncode, 143, output)
                self.assertIn('released slot 0', output)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                    child.wait()
        self.assertEqual((self.root / 'trace').read_text().splitlines(), ['acquire-stalled'])
        self.assertEqual(list(locks.glob('slot-*.txt*')), [])
        self.assertEqual(list((self.root / 'output').glob('.plugin.*')), [])

    def stub_driver(self):
        self.executable('plugin/node_modules/.bin/tsx', CHILD)
        (self.root / 'scripts/nb2-t7/descriptors.py').write_text('')
        (self.root / 'plugin/package-lock.json').touch()
        (self.root / 'output').mkdir()
        for path in ('pins.json', 'plugin-lib.sha256'):
            shutil.copy(self.root / 'scripts/nb2-t7/qualification-pins.json', self.root / 'output' / path)
        (self.root / 'test-nodes/utb').mkdir(parents=True)
        for path in ('utb-genesis.id', 'execution-genesis-hash', 'utb/utb-manifest.json'):
            (self.root / 'test-nodes' / path).touch()
        (self.root / 'testvectors/nb2-continuation-v1.1-supplement/descriptors').mkdir(parents=True)
        (self.root / 'scripts/evmtx').mkdir()
        (self.root / 'scripts/evmtx/main.go').write_text('const testKeyHex = "00"\n')

    def test_repeated_signals_remove_driver_scratch(self):
        self.stub_driver()
        self.assertEqual(self.interrupt_twice('drive.sh', 'rpc', 'agg', '1', 'history'),
                         ['child-ready', 'child-term', 'child-exit'])
        self.assertEqual(list((self.root / 'output').glob('.driver.*')), [])

    def test_driver_spacing_respects_the_artifact_pins(self):
        self.stub_driver()
        self.executable('plugin/node_modules/.bin/tsx', '#!/bin/sh\necho "$NB2_SEAL_SPACING"\n')
        (self.root / 'test-nodes/shard-conf-8_0.json').write_text(
            '{"partitionParams":{"min_certified_block_interval":"1s"}}')
        pins = self.root / 'output/pins.json'
        for paced, override, expected in ((False, '', '0'), (True, '', '11'), (True, '0', '0'), (False, '11', None)):
            with self.subTest(paced=paced, override=override):
                pins.write_text(json.dumps({'sealSpacingAbi': paced}))
                result = subprocess.run(
                    ['bash', 'scripts/nb2-t7/drive.sh', 'rpc', 'agg', '1', 'history'],
                    cwd=self.root, env={**self.env, 'NB2_SEAL_SPACING': override},
                    capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 2 if expected is None else 0, result.stderr)
                if expected is None:
                    self.assertIn('NB2_SEAL_SPACING requires the paced contract pins', result.stderr)
                else:
                    self.assertEqual(result.stdout.strip(), expected)
                    self.assertEqual((self.root / 'output/seal-spacing.txt').read_text().strip(), expected)

    def test_stalled_driver_is_killed_before_scratch_removal(self):
        self.stub_driver()
        self.assertEqual(self.interrupt_twice('drive.sh', 'rpc', 'agg', '1', 'history', allow_exit=False),
                         ['child-ready', 'child-term'])
        self.assertEqual(list((self.root / 'output').glob('.driver.*')), [])

    def test_sdk_is_rebuilt_from_the_pin_without_ignored_inputs(self):
        source = self.root / 'source'
        source.mkdir()
        real_env = {**self.env, 'PATH': os.environ['PATH']}

        def run(*args):
            subprocess.run(args, cwd=source, env=real_env, check=True, capture_output=True, text=True)

        run('git', 'init', '-q')
        (source / '.gitignore').write_text('lib/\nnode_modules/\n')
        (source / 'package.json').write_text(json.dumps(dict(
            name='nb2-provenance-test', version='1.0.0', scripts={'build': 'node build.cjs'})))
        (source / 'package-lock.json').write_text(json.dumps({
            'name': 'nb2-provenance-test', 'version': '1.0.0', 'lockfileVersion': 3,
            'packages': {'': {'name': 'nb2-provenance-test', 'version': '1.0.0'}},
        }))
        (source / 'build.cjs').write_text("""
const fs = require('node:fs');
const dir = 'packages/native-bridge-plugin/lib/nb2';
if (fs.existsSync(dir) || fs.existsSync('node_modules/poison.js')) process.exit(17);
fs.mkdirSync(dir, { recursive: true });
fs.copyFileSync('input.js', dir + '/index.js');
""")
        (source / 'input.js').write_text('export const value = "pinned";\n')
        run('git', 'add', '.')
        run('git', '-c', 'user.email=test@example.invalid', '-c', 'user.name=Lane test', 'commit', '-qm', 'pin')
        revision = subprocess.check_output(['git', '-C', source, 'rev-parse', 'HEAD'], env=real_env, text=True).strip()
        poison = source / 'packages/native-bridge-plugin/lib/nb2/index.js'
        poison.parent.mkdir(parents=True)
        poison.write_text('export const value = "poisoned";\n')
        (source / 'node_modules').mkdir()
        (source / 'node_modules/poison.js').touch()
        destination = self.root / 'rebuilt'
        run('bash', SCRIPTS / 'build-plugin.sh', source, revision, destination)
        built = destination / poison.relative_to(source)
        self.assertEqual(built.read_text(), (source / 'input.js').read_text())
        self.assertIn('poisoned', poison.read_text())


if __name__ == '__main__':
    unittest.main()
