#!/usr/bin/env python3
"""vr-exactk-member: the exact-K recovery of a committed but unacknowledged primary whose members differ from K's (amended revision 4).

The #1575 stage (`vr-exactk-recover`) stalls an election whose successor J has the same members as K, so the shard stops that deny J's EVM
quorum also take away K's own: it cannot show whether K's EVM stays halted when K's nodes are up. This stage makes J differ from K by
membership and keeps K's own quorum up through the stall:

1. On a fresh generation (root epoch 1), a joiner f is bound into the registry under the standing deployment. The next election seats it, so
   the committee becomes K, five seats (the four genesis members and f), and its acknowledgement certifies.
2. A second joiner g is bound once an election is already reserved (that one misses it), and f asks for its retirement (`validator exit`:
   in a standing generation the cancelled standing consent is what makes the composer treat the member as Removing). Both are in the EVM
   before the next election reserves, so its roster is K without f and with g -- one removed and one added, which `continuity_problems`
   judges admissible (3*max(1,1) < min(5,5), the distance 1/5 + 1/5 below the packaged 1/2, the unchanged-binding overlap above two thirds of
   both committees). K must not seat g yet: an interim election that admitted it would leave J a loss of one in K, which cannot be stalled
   with K's own quorum up (J needs three stops of five, all of them members of K, which can afford only two).
3. That election is stalled the way the host lanes stall one (no product hook stalls an acknowledgement): the vrdev `vr-freeze.hold` marker
   holds the Freeze while enough shard nodes stop that J cannot certify a block, and the stall window records what the roots and the EVM do.
   The markers are set only after a boundary settled (an election committed, nothing staged), so the election they hold is the first one to
   reserve after the retirement -- the change -- and never one that was already in flight. The stop set is chosen from K's installed
   configuration's weights, and every sample of the window also reads the shard services that run and states both sides of the arrangement --
   J below its request threshold, K at or above its own -- so an EVM that stays flat because K lost its quorum cannot pass for the Freeze.
4. The operator asks for the exact recovery (`{"vrRecovery": true}`, what `ubft root handoff propose --vr-recovery` sends). It must restore
   exactly K -- the four genesis members and f, still seated although it has requested retirement (the design's retention rule) -- supersede
   J's H record, and carry no proofs, no readiness and no changes. The recovery epoch activates and its acknowledgement certifies.

The stall arithmetic is the shard's request threshold floor(W/2)+1 and the root's floor(2W/3)+1, on unit weights. With K = {1,2,3,4,f} and
J = {1,2,3,4,g}, stopping the shard nodes of g, 3 and 4 leaves J at 2 of 5 (below its threshold of 3) and K at 3 of 5 (its own threshold
exactly): only the Freeze can explain K's EVM not certifying. The weights are read from K's and J's installed configurations and asserted to be 1
each, the stopped set is computed and checked to exist at run time, and both sides are re-read in every sample of the window.

Run on a fresh standing v2 generation from a vrdev build of ubft, after the `up` stage:

    rehearse.py --generation G --evidence E --ubft UBFT --checkpoint-evidence BIN --stages up,vr-exactk-member

See docs/ci-lanes.md for what it takes and costs. Evidence: `exactk-member/` (before.json, k.json, f-, g-apply.log, seated-*.json,
stall-arithmetic.json, membership.json, stall-window.json, recovery-plan.json, recovery-facts.json, state-after.json, epoch<N>/, times.json).
"""
import json
import shutil
import subprocess
import time

import handoff_ops
import joiner as joiner_lib
import pos_join
import vr_exactk
import vr_late_joiner
import vr_recover
from vr_exactk import LOG_KEYWORDS, RECOVERY_ASK_SECONDS, STALL_EVERY, STALL_QUIET, STALL_WINDOW, VR_REGISTRY, ZERO, \
    recovery_problems, stall_problems, stall_summary, utc
from vr_recover import assert_ack_child, certified_freeze_parent, genesis_identity

JOIN_WEI = 200 * 10**18   # the funder's payment to a joiner's owner: its bond and the gas of the enrollment (as the late-joiner stage)


# --- pure parts (unit tested in test_vr_exactk_member.py) ----------------------------------------------------------------------------------

def threshold(weights):
    """The EVM shard's request threshold for a committee of these weights: floor(W/2)+1 (core/quorumweight/request.go). What certifying a
    block needs."""
    return sum(weights.values()) // 2 + 1


def root_threshold(total):
    """The root quorum for a total root weight: floor(2W/3)+1 (core/quorumweight Threshold), the threshold the roots vote with."""
    return 2 * total // 3 + 1


def membership_change(k, j):
    """(removed, added) between two committees, an identity being its name: what `core/continuity` measures."""
    k, j = set(k), set(j)
    return len(k - j), len(j - k)


def continuity_problems(k, j):
    """The continuity rule's bounds for the step K -> J with unit weights, as `core/continuity` judges it: the strict turnover
    3*max(removed,added) < min(|K|,|J|), the normalized distance D = removed/|K| + added/|J| against the packaged 1/2, and the
    unchanged-binding overlap strictly above two thirds of both committees. An empty list is an admissible step."""
    removed, added = membership_change(k, j)
    problems = []
    if 3 * max(removed, added) >= min(len(k), len(j)):
        problems.append(f'3*max(removed {removed}, added {added}) >= min(|K| {len(k)}, |J| {len(j)}): the turnover is at or past one third')
    unchanged_k, unchanged_j = len(k) - removed, len(j) - added
    if 3 * unchanged_k <= 2 * len(k) or 3 * unchanged_j <= 2 * len(j):
        problems.append(f'the unchanged-binding weight ({unchanged_k}/{len(k)}, {unchanged_j}/{len(j)}) is not strictly above two thirds')
    if 2 * (removed * len(j) + added * len(k)) > len(k) * len(j):
        problems.append(f'the distance {removed}/{len(k)} + {added}/{len(j)} is above the packaged 1/2')
    return problems


def stop_shards(rosters, k_weights, protect=()):
    """The entities whose shard nodes stop so that every roster in `rosters` (the committee the stalled epoch may install, one entry per
    possibility, {entity: weight}) is below its own request threshold while the members of K keep theirs: free stops first (entities outside
    K), then the entities in every roster, then the highest index, one at a time; `protect` names entities stopped only when nothing else works
    (the member whose shard the run is about). An entity in no roster is never stopped: it costs K without taking anything from J. Raises
    ValueError when no set of stops satisfies both -- a stall that cost K its own quorum would show nothing about the Freeze."""
    k_threshold = threshold(k_weights)
    in_play = {entity for roster in rosters for entity in roster}

    def rank(entity):
        # free stops first (outside K), then the entities that are in every roster (they count against all of them), then the highest index;
        # `protect` last
        return (entity in protect, entity in k_weights, -sum(1 for roster in rosters if entity in roster), -entity)
    order = sorted(in_play, key=rank)
    stopped = []
    for entity in order:
        stopped.append(entity)
        below = all(sum(w for i, w in roster.items() if i not in stopped) < threshold(roster) for roster in rosters)
        if below and sum(w for i, w in k_weights.items() if i not in stopped) >= k_threshold:
            return sorted(stopped)
    raise ValueError(f'no set of shard stops leaves every roster of {rosters} below its threshold and K at or above its own')


def quorum_facts(k_weights, j_weights, running):
    """The stop arrangement as ONE stall sample shows it: the weight each committee still has among the shard services that run (`running`, the
    set of entities whose shard service is up), against each committee's own request threshold. A sample is only evidence of the Freeze while J is
    below its threshold and K is at or above its own."""
    live_k = {entity: weight for entity, weight in k_weights.items() if entity in running}
    live_j = {entity: weight for entity, weight in j_weights.items() if entity in running}
    k, j = sum(live_k.values()), sum(live_j.values())
    return {'K': {'live': live_k, 'weight': k, 'threshold': threshold(k_weights), 'hasQuorum': k >= threshold(k_weights)},
            'J': {'live': live_j, 'weight': j, 'threshold': threshold(j_weights), 'belowThreshold': j < threshold(j_weights)}}


def stop_arrangement(k_weights, j_weights, running, stopped):
    """One stall sample's stop arrangement: over the entities whose shard service is up (`running`), which weight each committee still has against
    its own request threshold, and which of the stopped services are down. The sample's `stops` is what the stage asserts on; `line` is the log line."""
    facts = quorum_facts(k_weights, j_weights, running)
    facts['shardServices'] = {'running': sorted(running), 'stopped': [i for i in stopped if i not in running],
                              'unexpectedlyDown': sorted((set(k_weights) | set(j_weights)) - set(running) - set(stopped))}
    facts['line'] = (f'K {facts["K"]["weight"]} of {sum(k_weights.values())} (threshold {facts["K"]["threshold"]}), '
                     f'J {facts["J"]["weight"]} of {sum(j_weights.values())} (threshold {facts["J"]["threshold"]})')
    return {'stops': facts, 'line': facts['line']}


def stall_facts(rosters, k_weights, stopped):
    """What the arrangement shows, for the evidence: the weight each roster and K have left with `stopped` down, their thresholds, and whether
    J is below its own (as intended) while K is at or above its own (so that only the Freeze can explain K's EVM not certifying)."""
    facts = {'stopped': sorted(stopped),
             'K': {'weight': sum(k_weights.values()), 'threshold': threshold(k_weights),
                   'left': sum(w for i, w in k_weights.items() if i not in stopped)}, 'rosters': []}
    facts['K']['hasQuorum'] = facts['K']['left'] >= facts['K']['threshold']
    for roster in rosters:
        left = sum(w for i, w in roster.items() if i not in stopped)
        facts['rosters'].append({'members': sorted(roster), 'weight': sum(roster.values()), 'threshold': threshold(roster), 'left': left,
                                 'belowThreshold': left < threshold(roster)})
    facts['ok'] = facts['K']['hasQuorum'] and all(r['belowThreshold'] for r in facts['rosters'])
    return facts


# --- the stage -----------------------------------------------------------------------------------------------------------------------------

class MemberChange(vr_exactk.ExactK):
    """The exact-K stage of a membership-changing primary: the election it stalls is the one that seats a joiner and drops a retiring member."""

    def __init__(self, r, helper):
        super().__init__(r, helper)
        self.ev = r.evidence / 'exactk-member'
        self.ev.mkdir(parents=True, exist_ok=True)
        self.k = None            # the seated joiner: the member K gains, and the one that requests retirement
        self.seated = None       # {'epoch', 'shardEpoch', 'conf'} of the epoch that seated it
        self.k_entities = []     # K as generation entities, from its acknowledged assignment's seats
        self.k_evms = []         # K as a committee of execution nodes
        self.k_roots = []        # K's root node ids, which the recovery facts must name
        self.k_weights = {}      # K for the stall arithmetic: {entity: weight}, unit weights in the package
        self.idents_k = {}       # entity -> identity of K
        self.k_assignment = None  # the assignment id K is acknowledged under
        self.stall_k = {}        # K's weights as K's installed configuration states them
        self.stall_j = {}        # J's weights as J's installed configuration states them
        self.positions_k = {}    # every identity of K's position (generation, lots, root keys)
        self.seats_k = []        # K's custody seats, in seat order
        # the Freeze is suppressed on every root that may lead the stalled election: the genesis members and, once enrolled, the joiners
        self.markers = [self.gen / f'validator{i}/root/vr-freeze.hold' for i in range(1, 7)]

    def act(self):
        """Enroll a joiner, let the next election seat it (the committee becomes K, five seats), then retire it and enroll a second: the next
        election is the stalled one."""
        self.k = self.enroll('f')
        self.seated = self.wait_seated(self.k)
        self.advance_seated(self.k, self.seated)
        self.remember_k()
        second = self.enroll('g', reserved_first=True)
        self.retire(self.k)
        self.stall_and_recover(self.observer, self.transport, second)

    # --- the joiners -----------------------------------------------------------------------------------------------------------------------
    def enroll(self, label, *, reserved_first=False):
        """Bind one more entity into the registry under the standing deployment: its keys, a fresh authority at the current scope, the funder's
        payment, and `validator apply` (the container's own enrollment). The entity is a candidate of every election that reserves after its
        bond, so with `reserved_first` the bond waits for an election to be reserved: that election misses the entity, and the following one
        -- the change if the retirement is already in the EVM -- is the stage's."""
        r, rec, gen = self.r, self.rec, self.gen
        info = joiner_lib.prepare(gen, r.ubft, index=self.next_entity())
        j, val = info['index'], gen / f'validator{info["index"]}'
        auth = val / 'auth'
        r.expect(r.ubft is not None, f'{label}: the stage has the pinned ubft (--ubft), which makes the joiner\'s keys and credentials')
        (auth / 'pop').mkdir(mode=0o700, exist_ok=True)
        subprocess.run([str(r.ubft), 'signing-authority', 'credential', '--out', str(auth / 'pop' / 'pop.cred')], check=True,
                       capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
        epoch = rec.root_view(self.observer)['activeEpoch']
        (auth / 'current-trust.json').write_bytes(rec.fetch(f'root{self.observer}', 'q3', 'trust-base', '--root-rpc', rec.root_rpc,
                                                           '--epoch', str(epoch)))
        certified = json.loads(rec.exec(f'root{self.observer}', 'ubft', 'validator', 'last-signed-uc', '--execution', 'http://127.0.0.1:8545',
                                        '--root-rpc', rec.root_rpc, '--epoch', str(epoch)).stdout)
        vr = json.loads((gen / 'network' / 'vr-deployment.json').read_text())
        standing = vr_recover.standing_pin(gen)
        r.expect(standing is not None, f'{label}: the generation enrolls it under the standing deployment (revision 4)')
        wallet = pos_join.new_wallet(r)
        owner, owner_key = wallet['address'], wallet['private_key']
        # the standing statement: its authority pins the generation's deployment, and `validator apply` authorizes its allocated offer
        policy = {'network': vr['networkWord'], 'chainId': r.manifest['chain_id'], 'registry': rec.deployment['registry'],
                  'authorized': [], 'standing': {**standing, 'authorized': []}}
        (auth / 'registration.json').write_text(json.dumps(policy) + '\n')
        (auth / 'lifetime').write_text('fail-stop\n')
        override_path = gen / handoff_ops.JOINER_OVERRIDE
        override = json.loads(override_path.read_text())
        services = override['services']
        services[f'authority{j}']['entrypoint'] = vr_recover.authority_entrypoint(
            services[f'authority{j}']['entrypoint'], info['evm'], epoch, certified['shardEpoch'] + 1, '/authority/current-trust.json',
            r.manifest['genesis_hash']) + ['--pending-join-scope']
        if epoch > 1 and '--install-handoff-epoch' not in services[f'root{j}']['entrypoint']:
            services[f'root{j}']['entrypoint'] = services[f'root{j}']['entrypoint'] + ['--install-handoff-epoch', str(epoch)]
        shipped = (gen / 'network' / 'ureth-flags.txt').read_text().split()
        services[f'ureth{j}']['entrypoint'] = vr_late_joiner.release_ureth_entry(services[f'ureth{j}']['entrypoint'], shipped)
        override_path.write_text(json.dumps(override, indent=1, sort_keys=True) + '\n')
        vr_recover.chown(val)
        # the operator home: the entity's keys, its owner key, the authority it runs, and validator.json as `validator apply` reads it
        home = val / 'join-operator'
        home.mkdir(mode=0o700)
        for rel in ('root/keys.json', 'root/node-info.json', 'jwt/jwt.hex', 'ureth-key/p2p-secret'):
            (home / rel).parent.mkdir(mode=0o700, exist_ok=True)
            shutil.copyfile(val / rel, home / rel)
        (home / 'operator').mkdir(mode=0o700)
        (home / 'operator/owner.key').write_text(owner_key + '\n')
        (home / 'authority').mkdir(mode=0o700)
        config = vr_recover.operator_config(r.manifest, rec.deployment, owner, 0)
        config['evmTransportKeys'] = 'evm-node/keys.json'   # the standing statement needs the shard node's transport signature
        (home / 'validator.json').write_text(json.dumps(config) + '\n')
        vr_recover.chown(home)
        r.rescan()
        rec.transport = handoff_ops.DockerTransport(gen)   # the override's pod is an entity of every later call
        self.transport = rec.transport
        # start it as the container does: the pod and the execution client, the fresh authority, then the root and the shard node
        rec.dc('up', '-d', '--no-deps', f'pod{j}', f'ureth{j}')
        r.wait(f'{label}: the joiner\'s execution client answers', lambda: self.evm_block_in(j) is not None, 180)
        rec.dc('up', '-d', '--no-deps', f'authority{j}')
        r.wait(f'{label}: the joiner\'s authority answers', lambda: rec.auth_status(j), 180)
        rec.exec(f'authority{j}', 'ubft', 'signing-authority', 'node-info', *vr_recover.OPERATOR, '--out', '/authority/node-info.json')
        vr_recover.chown(auth)
        rec.dc('up', '-d', '--no-deps', f'root{j}', f'shard{j}')
        r.wait(f'{label}: the joiner\'s root answers as a follower', lambda: rec.root_view(j), 300)
        r.wait(f'{label}: the joiner follows the network\'s execution head', lambda: (lambda mine, tip: mine if tip - mine <= 2 else None)(
            self.evm_block_in(j), self.evm_block(self.observer)), 900, every=10)
        r.funder_send(owner, JOIN_WEI)
        (auth / 'pos-policy-template.json').write_text(json.dumps({'network': vr['networkWord'], 'chainId': r.manifest['chain_id'],
                                                                  'election': rec.deployment['election']}) + '\n')
        vr_recover.chown(auth)
        if reserved_first:
            r.wait(f'{label}: an election is reserved before its bond (that one misses it)', lambda: (lambda v: v if v.lower() != ZERO else None)(
                self.word(rec.deployment['election'], 'openResult()')), self.election_wait, every=3)
        applied = rec.cli(self.observer, home, 'validator', 'apply', '--wait', '5m', '--pin-pos-policy', '/home/authority/pos-policy-template.json',
                          mounts=[(auth, '/home/authority'), (val / 'evm', '/home/evm-node:ro')], check=False)
        text = applied.stdout + applied.stderr
        r.keep_redacted(self.ev / f'{label}-apply.log', text)
        ident = json.loads((home / 'validator.json').read_text()).get('id')
        r.expect(applied.returncode == 0 and bool(ident) and f'pinned the signing authority\'s P85 scope to identity {ident}' in text,
                 f'{label}: one validator apply registered, bonded and delegated the joiner, pinning its authority to the identity it registered',
                 f'{ident}: ' + r.scrub(text.strip()[-300:]))
        self.mark(f'{label}-enrolled')
        return {'label': label, 'index': j, 'evm': info['evm'], 'root': info['root'], 'val': val, 'auth': auth, 'home': home,
                'owner': owner, 'ident': int(ident)}

    def next_entity(self):
        """The generation's next free entity index: `joiner.prepare` would take the base Compose file's last entity, which the earlier
        joiner's override already owns."""
        compose = json.loads((self.gen / 'compose.yaml').read_text())['services']
        override = self.gen / handoff_ops.JOINER_OVERRIDE
        if override.is_file():
            compose = {**compose, **json.loads(override.read_text())['services']}
        return max(int(n[3:]) for n in compose if n.startswith('pod') and n[3:].isdigit()) + 1

    def evm_block_in(self, pod):
        """Entity `pod`'s own execution height. A joiner has no rpc sidecar and its client serves RPC on its pod's loopback only, so it is asked
        from a throwaway container inside that namespace (the late-joiner stage reads its head the same way)."""
        code = ('import json,urllib.request as u;r=u.Request("http://127.0.0.1:8545",json.dumps({"jsonrpc":"2.0","id":1,"method":"eth_blockNumber",'
                '"params":[]}).encode(),{"Content-Type":"application/json"});print(int(json.load(u.urlopen(r,timeout=10))["result"],16))')
        done = subprocess.run(['docker', 'run', '--rm', '--network', f'container:{self.rec.transport.holder(pod)}', '--read-only', '--cap-drop', 'ALL',
                               '--security-opt', 'no-new-privileges', '--entrypoint', 'python3', self.rec.image, '-c', code],
                              text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=90)
        if done.returncode or not done.stdout.strip():
            raise ValueError(f'no height from entity {pod}: {(done.stdout + done.stderr).strip()[-160:]}')
        return int(done.stdout.strip())

    def installed(self, evm_node):
        """(shard epoch, configuration) of an installed shard configuration naming `evm_node`, or None while the roots do not hold one."""
        for n in range(0, 12):
            conf = self.installed_conf(n)
            if conf and any(v['nodeId'] == evm_node for v in conf['validators']):
                return n, conf
        return None

    def installed_conf(self, shard):
        """The shard configuration of one installed shard epoch, or None."""
        try:
            return json.loads(self.rec.fetch(f'root{self.observer}', 'q3', 'shard-conf', '--root-rpc', self.rec.root_rpc, '--epoch', str(shard)))
        except subprocess.CalledProcessError:
            return None   # not a configuration of this chain

    def wait_seated(self, joiner):
        """The next election seats the entity: an installed configuration names its execution node, and the roots certify a block of that
        shard epoch."""
        r, rec = self.r, self.rec
        shard, conf = r.wait(f'{joiner["label"]} is a validator of an installed configuration (the election that seats it activated)',
                             lambda: self.installed(joiner['evm']), self.election_wait * 2, every=5)
        (self.ev / f'seated-{joiner["label"]}-shard{shard}.json').write_text(json.dumps(conf, indent=1) + '\n')
        r.expect(len(conf['validators']) == len(self.members) + 1,
                 f'the election seats {joiner["label"]}: the committee grows to {len(self.members) + 1}', str(len(conf['validators'])))
        ack = r.wait(f'the roots certify a block of shard epoch {shard} (the seated committee acknowledged)',
                     lambda: (lambda u: u if u and u['shardEpoch'] == shard else None)(rec.verified_uc(self.observer)), 600, every=3)
        epoch = rec.root_view(self.observer)['activeEpoch']
        r.expect(epoch == shard + 1, f'root epoch {epoch} is the one the seated committee activated', f'shard epoch {shard}')
        (self.ev / f'seated-{joiner["label"]}.json').write_text(json.dumps({'epoch': epoch, 'shardEpoch': shard, 'conf': conf, 'uc': ack}, indent=1) + '\n')
        self.mark(f'{joiner["label"]}-seated')
        return {'epoch': epoch, 'shardEpoch': shard, 'conf': conf}

    def advance_seated(self, joiner, seated):
        """The seated joiner's authority advances to its own epoch with the verified activation proofs and its shard node restarts on the new
        session: from here the entity signs in K, which is what lets K keep its own quorum through the stall."""
        r, rec = self.r, self.rec
        j, auth = joiner['index'], joiner['auth']
        (auth / 'activated-shard.json').write_text(json.dumps(seated['conf']))
        vr_recover.chown(auth)
        rec.exec(f'authority{j}', 'ubft', 'signing-authority', 'complete-enrollment', *vr_recover.OPERATOR, '--shard-conf', '/authority/activated-shard.json')
        advanced = vr_late_joiner.advance_joiner(rec, j, auth, seated['epoch'], self.observer)
        (self.ev / f'{joiner["label"]}-authority.json').write_text(json.dumps(advanced, indent=1) + '\n')
        r.expect(advanced['rootEpoch'] == seated['epoch'] and not advanced['retired'],
                 f'{joiner["label"]}\'s authority serves root epoch {seated["epoch"]}', str(advanced))
        self.mark(f'{joiner["label"]}-advanced')

    def remember_k(self, second=None):
        """K as custody committed it: the entities its acknowledged assignment seats (the genesis members, the seated joiner and, if an
        election seated it before the stall, the second joiner), their execution nodes, root node ids, weights, custody positions and seats.
        The stall's arithmetic is K against the roster the stalled election installs; the recovery must restore exactly these."""
        r = self.r
        before = self.custody_state()
        seats = self.seats(before['lastAckedAssignment'])
        idents = [row[0] for row in seats]
        entities = [self.entity_of(ident, second) for ident in idents]
        r.expect(len(set(entities)) == len(entities), 'every seat of the acknowledged assignment is one entity of this generation', str(entities))
        r.expect(self.k['index'] in entities, 'the seated joiner is a member of K', str(entities))
        self.k_entities = sorted(entities)
        self.idents_k = {entity: ident for entity, ident in zip(entities, idents)}
        self.k_evms = [self.evm_node_of(entity, second) for entity in self.k_entities]
        self.k_roots = [self.root_node_of(entity, second) for entity in self.k_entities]
        self.k_weights = {entity: 1 for entity in self.k_entities}
        self.k_assignment = before['lastAckedAssignment']
        self.positions_k = {entity: self.rec.position(ident) for entity, ident in zip(entities, idents)}
        self.seats_k = seats
        (self.ev / 'k.json').write_text(json.dumps({'entities': self.k_entities, 'identities': idents, 'evmNodes': self.k_evms,
                                                    'roots': self.k_roots, 'seats': seats, 'assignment': self.k_assignment,
                                                    'positions': self.positions_k}, indent=1) + '\n')

    def entity_of(self, ident, second=None):
        """The generation entity holding identity `ident`: a genesis member, the seated joiner, or the second joiner once enrolled."""
        for i in self.members:
            if genesis_identity(self.gen, i)[0] == ident:
                return i
        for joiner in (self.k, second):
            if joiner is not None and joiner['ident'] == ident:
                return joiner['index']
        raise ValueError(f'identity {ident} is no entity of this generation')

    def evm_node_of(self, entity, second=None):
        """Entity `entity`'s execution node id: a genesis member's or a joiner's own."""
        for joiner in (self.k, second):
            if joiner is not None and joiner['index'] == entity:
                return joiner['evm']
        return genesis_identity(self.gen, entity)[3]

    def node_entities(self, second=None):
        """Every execution node of K (and of the joiner) mapped to the generation entity that runs it."""
        nodes = {self.evm_node_of(entity, second): entity for entity in self.k_entities}
        nodes.setdefault(second['evm'], second['index'])
        return nodes

    def node_weights(self, conf, nodes):
        """An installed shard configuration's weights as {entity: weight}, every validator resolved through `nodes` (an unknown node id is an
        error, not a silent skip)."""
        weights, unknown = {}, []
        for validator in conf['validators']:
            entity = nodes.get(validator['nodeId'])
            if entity is None:
                unknown.append(validator['nodeId'])
            else:
                weights[entity] = validator['stake']
        if unknown:
            raise ValueError(f'the installed configuration names nodes that are no entities of this generation: {unknown}')
        return weights

    def installed_k(self, before):
        """K's installed shard configuration: the newest one installed before shard epoch `before` whose validators are exactly K's nodes."""
        for shard in range(before - 1, -1, -1):
            conf = self.installed_conf(shard)
            if conf and sorted(v['nodeId'] for v in conf['validators']) == sorted(self.k_evms):
                return shard, conf
        raise ValueError(f'no installed shard configuration before {before} names exactly K ({sorted(self.k_evms)})')

    @staticmethod
    def running_shards(services):
        """The entities whose shard service is in a `docker compose ps --services` set."""
        return {int(name[5:]) for name in services if name.startswith('shard') and name[5:].isdigit()}

    def stop_sample(self):
        """One stall sample's stop arrangement, read in the same instant as the EVM height: the shard services that run now, and both sides of
        the arrangement over them."""
        running = self.running_shards(self.r.compose('ps', '--services', '--status', 'running').split())
        return stop_arrangement(self.stall_k, self.stall_j, running, self.stopped)

    def root_node_of(self, entity, second=None):
        """Entity `entity`'s root node id: a genesis member's or a joiner's own."""
        for joiner in (self.k, second):
            if joiner is not None and joiner['index'] == entity:
                return joiner['root']
        return self.transport.root_node_id(entity)

    def retire(self, joiner):
        """The seated joiner asks for its retirement: the next election's roster excludes it."""
        r, rec = self.r, self.rec
        done = rec.cli(self.observer, joiner['home'], 'validator', 'exit',
                       mounts=[(joiner['auth'], '/home/authority'), (joiner['val'] / 'evm', '/home/evm-node:ro')], check=False)
        text = done.stdout + done.stderr
        r.keep_redacted(self.ev / f'{joiner["label"]}-exit.log', text)
        r.expect('retirement requested' in done.stdout, f'{joiner["label"]} requested identity {joiner["ident"]}\'s retirement',
                 r.scrub(done.stdout.strip()[-300:]))
        self.mark(f'{joiner["label"]}-retired')

    # --- the stalled election --------------------------------------------------------------------------------------------------------------
    def stall_and_recover(self, observer, transport, second):
        election_wait = self.election_wait
        r, rec, ev = self.r, self.rec, self.ev
        # 1. the retirement is in the EVM, so the first election to reserve from now on carries the change: hold that election's Freeze.
        #    The markers are set at a settled boundary (an epoch activation, no result open), where the next reserve is an epoch gap away,
        #    so the election held at Prepare is the change one -- not an in-flight election that reserved before the retirement.
        self.hold_the_freeze(observer, transport, election_wait)
        target = rec.root_view(observer)['activeEpoch'] + 1
        # K as the stall finds it: the retirement is in the EVM and the acknowledged assignment is the last one to have activated, so K may
        # already seat the second joiner when an interim election admitted it -- the arithmetic below covers both rosters
        self.remember_k(second)
        result = self.word(VR_REGISTRY, 'openOutput()').lower()
        r.expect(result != ZERO, 'Prepare froze a published result (the committed primary J)', result)
        frozen_at = self.evm_block(observer)
        # 2. the stops: J below its request threshold, K at or above its own. K must not seat the second joiner yet: the change election adds
        #    it, and a K that already seats it could not be stalled without losing its own quorum (J would be a loss of one in K, which costs
        #    K a stop for every stop it takes from J)
        r.expect(second['index'] not in self.k_entities, 'K does not seat the second joiner yet: the change election adds it', str(self.k_entities))
        # K's weights are the installed configuration's, not the harness's; J's are read from J's own configuration once it installs (step 3), and
        # the stop set is chosen with the joiner at the unit weight every standing enrollment of the package is given (asserted there too)
        nodes = self.node_entities(second)
        shard_k0, conf_k0 = self.installed_k(rec.root_view(observer)['activeEpoch'])
        k_weights = self.node_weights(conf_k0, nodes)
        j_weights = {entity: weight for entity, weight in k_weights.items() if entity != self.k['index']}
        j_weights.setdefault(second['index'], 1)
        stopped = stop_shards([j_weights], k_weights, protect=(self.k['index'],))
        facts = stall_facts([j_weights], k_weights, stopped)
        (ev / 'stall-arithmetic.json').write_text(json.dumps(facts, indent=1) + '\n')
        r.expect(facts['ok'], f'stopping the shard nodes of entities {stopped} leaves J below its request threshold and K at or above its own',
                 '; '.join(f'roster {roster["members"]}: {roster["left"]} of {roster["weight"]} against threshold {roster["threshold"]}'
                           for roster in facts['rosters'])
                 + f'; K {facts["K"]["left"]} of {facts["K"]["weight"]} against threshold {facts["K"]["threshold"]}')
        self.stopped = stopped
        r.compose('stop', *[f'shard{i}' for i in stopped])
        running = set(r.compose('ps', '--services', '--status', 'running').split())
        r.expect(not any(f'shard{i}' in running for i in stopped), f'the shard nodes of entities {stopped} stopped (J\'s EVM quorum cannot form)')
        r.expect(f'shard{self.k["index"]}' in running, 'the retiring member\'s shard node keeps running: it is in K, and K keeps its quorum')
        r.expect(all(f'shard{i}' in running for i in self.members if i not in stopped), 'the other genesis shard nodes keep running')
        at_release = quorum_facts(k_weights, j_weights, self.running_shards(running))
        r.expect(at_release['K']['hasQuorum'] and at_release['J']['belowThreshold'],
                 f'at the release K has {at_release["K"]["weight"]} of {sum(k_weights.values())} (threshold {at_release["K"]["threshold"]}) and J '
                 f'{at_release["J"]["weight"]} of {sum(j_weights.values())} (threshold {at_release["J"]["threshold"]})',
                 json.dumps(at_release))
        self.mark('shards-stopped')
        for marker in self.created:
            marker.unlink()
        self.created = []
        self.mark('freeze-released')
        activation = r.wait(f'the verified activation of root epoch {target} (J, with the membership change)',
                            lambda: rec.activation_record(observer, target), election_wait)
        (ev / 'activation-j.json').write_text(json.dumps(activation, indent=1) + '\n')
        self.mark('j-activated')
        parent_j = certified_freeze_parent(activation, target)
        frozen = r.wait('the certified Freeze parent is served', lambda: r.ureth(observer, 'eth_getBlockByHash', [parent_j, False]), 120)
        r.expect(int(frozen['number'], 16) >= frozen_at, 'the Freeze parent is at or after the block the Prepare froze',
                 f'{int(frozen["number"], 16)} vs {frozen_at}')
        frozen = {'hash': frozen['hash'], 'number': frozen['number']}
        # 3. J's members, from the configuration J installed: they must differ from K's, and the step must be admissible
        shard_j, conf_j = r.wait('the roots serve J\'s installed shard configuration', lambda: self.installed(second['evm']), 300)
        (ev / 'j-shard-conf.json').write_text(json.dumps(conf_j, indent=1) + '\n')
        j_evms = [v['nodeId'] for v in conf_j['validators']]
        removed, added = membership_change(self.k_evms, j_evms)
        problems = continuity_problems(self.k_evms, j_evms)
        (ev / 'membership.json').write_text(json.dumps({'K': self.k_evms, 'J': j_evms, 'removed': removed, 'added': added, 'problems': problems,
                                                        'retiringMember': self.k['evm'], 'joiningMember': second['evm'],
                                                        'Kentities': self.k_entities}, indent=1) + '\n')
        r.expect((removed, added) != (0, 0), 'J\'s members differ from K\'s', f'removed {removed}, added {added}')
        r.expect(not problems, f'the step K -> J is admissible under the continuity rule (removed {removed}, added {added})', '; '.join(problems))
        r.expect(set(self.k_evms) - set(j_evms) == {self.k['evm']}, 'the member K loses is the one that requested retirement', str(self.k['evm']))
        r.expect(set(j_evms) - set(self.k_evms) == {second['evm']}, 'the member J gains is the joiner bound for this election', str(second['evm']))
        # the arithmetic the window must confirm, from the two installed configurations: the harness's stop set is right only on unit weights,
        # and the samples below check it against these numbers rather than against the assumption that chose them
        shard_k, conf_k = self.installed_k(shard_j)
        self.stall_k, self.stall_j = self.node_weights(conf_k, nodes), self.node_weights(conf_j, nodes)
        installed_weights = {'K': {'shardEpoch': shard_k, 'weights': self.stall_k, 'threshold': threshold(self.stall_k)},
                             'J': {'shardEpoch': shard_j, 'weights': self.stall_j, 'threshold': threshold(self.stall_j)}}
        (ev / 'installed-weights.json').write_text(json.dumps(installed_weights, indent=1) + '\n')
        every = list(self.stall_k.values()) + list(self.stall_j.values())
        r.expect(all(weight == 1 for weight in every), 'both installed committees carry unit weights: the stall arithmetic is their own, read from '
                 'the configurations, not the harness\'s assumption', f'K {sorted(self.stall_k.values())}, J {sorted(self.stall_j.values())}')
        r.expect(set(self.stall_k) == set(self.k_entities) and set(self.stall_j) == (set(self.k_entities) - {self.k['index']}) | {second['index']},
                 'the installed configurations seat exactly K and exactly J, as entities of this generation',
                 f'K {sorted(self.stall_k)}, J {sorted(self.stall_j)}')
        # 4. the stall window: observation only, with the stop arrangement in every sample
        trust_j = ev / f'trust-base-epoch{target}.json'
        trust_j.write_bytes(rec.fetch(f'root{observer}', 'q3', 'trust-base', '--root-rpc', rec.root_rpc, '--epoch', str(target)))
        j_roots = sorted(n['nodeId'] for n in json.loads(trust_j.read_text())['rootNodes'])
        samples = self.observe_window(observer, transport, target, shard_j, frozen, result, sample=self.stop_sample)
        summary = stall_summary(samples)
        problems = stall_problems(samples, STALL_WINDOW, STALL_QUIET, STALL_EVERY)
        lost = [s['t'] for s in samples if not s['stops']['K']['hasQuorum']]
        denied = [s['t'] for s in samples if not s['stops']['J']['belowThreshold']]
        (ev / 'stall-probes.json').write_text(json.dumps({'samples': len(samples), 'problems': problems, 'KQuorumLostAt': lost,
                                                          'JQuorumAt': denied}, indent=1) + '\n')
        r.expect(not problems, 'J\'s shard certifies no block of its epoch: every probe succeeded through the window and the acknowledgement '
                 'child of the Freeze parent never certified', '; '.join(problems) or f'{len(samples)} samples of a {STALL_WINDOW} s window')
        r.expect(not lost, 'K is at or above its own request threshold in every sample of the window: the retiring member\'s shard node and the '
                 'shared ones stayed up, so the halt is not K losing its quorum',
                 f'below at {lost}' if lost else f'{len(samples)} samples, K at {samples[-1]["stops"]["K"]["weight"]} of '
                 f'{sum(self.stall_k.values())} against {samples[-1]["stops"]["K"]["threshold"]}')
        r.expect(not denied, 'J is below its request threshold in every sample of the window: its stopped members never certify a block',
                 f'at its threshold at {denied}' if denied else f'{len(samples)} samples, J at {samples[-1]["stops"]["J"]["weight"]} of '
                 f'{sum(self.stall_j.values())} against {samples[-1]["stops"]["J"]["threshold"]}')
        after_stall = self.custody_state()
        r.expect(after_stall['lastAckedAssignment'] == self.k_assignment and after_stall['openOutput'] == result,
                 'custody still names K as acknowledged and VR still holds J\'s result open (J is committed, unacknowledged)',
                 f'{after_stall["lastAckedAssignment"]}')
        logs = self.logs()
        (ev / 'stall-window.json').write_text(json.dumps({
            'epoch': target, 'result': result, 'stoppedShards': stopped, 'summary': summary, 'samples': samples, 'custody': after_stall,
            'committees': {'K': sorted(self.k_roots), 'J': j_roots, 'JShardMembers': j_evms, 'KShardMembers': self.k_evms,
                           'rootsSameMembership': j_roots == sorted(self.k_roots)},
            'weights': {'K': self.stall_k, 'J': self.stall_j, 'thresholds': {'K': threshold(self.stall_k), 'J': threshold(self.stall_j)}},
            'stopArrangement': {'shardEpochs': {'K': shard_k, 'J': shard_j}, 'everySample': {'KHasQuorum': not lost, 'JBelowThreshold': not denied}},
            'rootLogLines': {f'root{i}': lines[-120:] for i, lines in logs.items()},
            'note': 'observation only: the stage adds no timer and asks nothing of the roots during the window'}, indent=1) + '\n')
        r.say(f'  stall window: roots advance={summary["rootsAdvance"]}, active epochs {summary["activeEpochs"]}, EVM blocks {summary["evmBlocks"]}, '
              f'acknowledged={summary["acknowledged"]}, FINDING (nothing progresses)={summary["finding"]}')
        self.mark('stall-observed')
        # 5. the operator asks for the exact recovery, over the roster J installed
        entities = self.roster_entities(trust_j)
        r.expect(bool(entities), 'the roster that endorses the recovery is a subset of the generation\'s entities', str(entities))
        plan = self.ask_recovery_over(handoff_ops.proposal_transport(self.gen, entities), trust_j)
        (ev / 'recovery-plan.json').write_bytes(plan)
        self.mark('recovery-endorsed')
        recovery_epoch = target + 1
        activation3 = r.wait(f'the verified activation of root epoch {recovery_epoch} (the recovery)',
                             lambda: rec.activation_record(observer, recovery_epoch), 300)
        (ev / 'activation-recovery.json').write_text(json.dumps(activation3, indent=1) + '\n')
        self.mark('recovery-activated')
        r.expect(activation3['epoch'] == recovery_epoch, 'the recovery epoch activates', f'root epoch {recovery_epoch}')
        # the recovery's leaders are J's entities -- the genesis members and the joiner g; a joiner alone may log the message the assertions look for
        handoff_logs = self.logs_of(entities)
        interesting = [(i, l) for i, lines in handoff_logs.items() for l in lines if 'VR recovery' in l or 'outcome' in l]
        (ev / 'root-recovery.log').write_text('\n'.join(f'root{i}: {l}' for i, l in interesting) + '\n')
        r.expect(any('VR recovery: the leader orders the Prepare' in l for lines in handoff_logs.values() for l in lines),
                 'a root logged that its leader ordered the exact recovery\'s Prepare')
        r.expect(any('VR recovery: the leader follows the exact recovery' in l for lines in handoff_logs.values() for l in lines),
                 'a root logged that its leader followed the exact recovery to the Freeze')
        # 6. exactly K, the seated joiner included
        raw = ev / 'raw'
        raw.mkdir(exist_ok=True)
        for e in (self.seated['epoch'], target, recovery_epoch):
            (raw / f'proof-envelope-{e}.cbor').write_bytes(rec.fetch(f'root{observer}', 'q3', 'proof-envelope', '--root-rpc', rec.root_rpc,
                                                                    '--epoch', str(e)))
        entries = self.utb_entries(recovery_epoch)
        facts = json.loads(self.run_helper('recovery-facts', '--epoch', recovery_epoch, '--raw', raw, '--plan', ev / 'recovery-plan.json',
                                          '--entries', entries))
        (ev / 'recovery-facts.json').write_text(json.dumps(facts, indent=1) + '\n')
        problems = recovery_problems(facts, self.k_roots)
        r.expect(not problems, 'exactly K is restored: the recovery kind, K\'s identities (the seated joiner included), superseding J, no proofs, '
                 'no readiness, no changes', '; '.join(problems)
                 or f'{facts["recovery"]["identities"]["count"]} identities, supersedes {facts["recovery"]["supersededH"][:18]}')
        # 7. the acknowledgement, custody and the election
        r.compose('start', *[f'shard{i}' for i in self.stopped])
        self.stopped = []
        self.mark('shards-restarted')
        parent_k = certified_freeze_parent(activation3, recovery_epoch)
        frozen_k = r.wait('the execution node serves the recovery\'s Freeze parent', lambda: rec.block(parent_k), 180)
        ack = r.wait(f'the verified UC of shard epoch {shard_j + 1} certifies the direct child of the recovery\'s Freeze parent',
                     lambda: rec.acknowledgement(observer, recovery_epoch, shard_j + 1, frozen_k), 600, every=3)
        self.mark('recovery-acknowledged')
        assert_ack_child(r.expect, ack['block'], frozen_k)
        (ev / 'ack-uc.json').write_text(json.dumps(ack, indent=1) + '\n')
        self.check_state(result, after_stall, self.positions_k, self.seats_k, self.idents_k)
        self.utb_checkpoint(recovery_epoch, raw)
        (ev / 'summary.json').write_text(json.dumps({'result': result, 'stalledEntities': stopped, 'removed': removed, 'added': added,
                                                     'rootEpochs': {'seated': self.seated['epoch'], 'primary': target, 'recovery': recovery_epoch},
                                                     'shardEpochs': {'seated': self.seated['shardEpoch'], 'primary': shard_j,
                                                                     'recovery': shard_j + 1},
                                                     'stallSummary': summary, 'times': self.times}, indent=1) + '\n')

    def hold_the_freeze(self, observer, transport, election_wait):
        """Set the vrdev freeze markers at a settled boundary and wait for the next election's Prepare: the change (the retirement is in the
        EVM, the joiner admitted) is in that election's roster, and no root proposes its Freeze until the markers are gone."""
        r, rec = self.r, self.rec
        election = rec.deployment['election']
        r.expect(all(not m.exists() for m in self.markers), 'the freeze markers are absent')

        def settled():
            if self.word(election, 'openResult()').lower() != ZERO:
                return None
            return True if (r.q3_status(observer, transport) or {}).get('staged') is None else None
        r.wait('the election in flight committed (no result open, nothing staged): a boundary settled', settled, election_wait * 2, every=2)
        self.mark('boundary-settled')
        for marker in self.markers:
            marker.touch(exist_ok=False)
            self.created.append(marker)
        self.mark('freeze-hold-set')

        def prepared():
            staged = (r.q3_status(observer, transport) or {}).get('staged') or {}
            return staged if staged.get('attempt') is not None else None
        staged = r.wait('the roots certify the change election\'s Prepare with the Freeze held', prepared, election_wait * 2)
        self.mark('prepare-certified')
        (self.ev / 'prepare.json').write_text(json.dumps(staged, indent=1) + '\n')
        return staged

    def logs_of(self, entities, since=None):
        """The same filtered log lines `ExactK.logs` collects, for `entities` rather than the genesis members: the recovery is endorsed by J's
        roster, which after a membership change includes the joiner g."""
        out = {}
        for i in entities:
            text = self.rec.dc('logs', '--no-color', '--timestamps', '--since', since or self.rec.since, f'root{i}', check=False).stdout
            out[i] = [line for line in text.splitlines() if any(key.lower() in line.lower() for key in LOG_KEYWORDS)]
        return out

    def roster_entities(self, trust):
        """The generation's entities whose root node ids `trust` names: the roster that endorses, which after a membership change is not the
        generation's entity list (a retired member's root is not one of them, an added member's is)."""
        ids = {n['nodeId'] for n in json.loads(trust.read_text())['rootNodes']}
        return [i for i in self.transport.entities if self.transport.root_node_id(i) in ids]

    def ask_recovery_over(self, transport, trust):
        """`vr-exactk`'s request, over the roster the stalled epoch installed rather than the generation's: its roots are the ones that
        endorse the recovery."""
        r = self.r
        request = json.dumps({'vrRecovery': True}).encode()
        deadline = time.monotonic() + RECOVERY_ASK_SECONDS
        refusals = []
        while True:
            try:
                with handoff_ops.logged_wrapper(self.gen, transport, prepare_timeout=120.0, incumbent_trust_base=trust) as wrapper:
                    plan = wrapper.plan(request, 1)
                    accepted = wrapper.attempt(request, 1, plan)
                r.expect(accepted >= 1, 'the roots endorsed the exact recovery', f'{accepted} endorsements')
                return plan
            except (handoff_ops.HandoffError, subprocess.TimeoutExpired) as error:
                refusals.append(f'{utc()} {error}')
                (self.ev / 'recovery-refusals.log').write_text('\n'.join(refusals) + '\n')
                r.say(f'  recovery request refused or failed: {str(error)[-300:]}')
                if time.monotonic() >= deadline or len(refusals) >= 6:
                    raise RuntimeError(f'the roots did not take the exact recovery request: {refusals[-1][-500:]}') from error
                time.sleep(20)


def run(r, helper):
    if (r.manifest.get('pos') or {}).get('profile') != 'vr-pos16':
        raise ValueError('vr-exactk-member needs a VR/P85 Compose generation')
    if not helper:
        raise ValueError('vr-exactk-member needs --checkpoint-evidence (go build -o BIN ./deploy/testnet/checkpoint-evidence)')
    MemberChange(r, helper).run()
