"""Sequential, reversible guard-removal audit. Run with a private GOCACHE."""
import os, pathlib, subprocess, json, sys
root=pathlib.Path(__file__).resolve().parents[4]
cases=[]
def guard(name,file,condition,pkg,test):
 cases.append((name,file,condition,'false && ('+condition+')',pkg,test))
def replace(name,file,old,new,pkg,test):
 cases.append((name,file,old,new,pkg,test))
A='evm/registry/artifact/artifact.go'; T='TestMeasuredProfileBoundaries'
guard('artifact-file-identity',A,'hex.EncodeToString(sum[:]) != "c094a1a6d56236474e68e5fda665f3d6fcc2c789743ede6e671c7f4f89279bcb"','evm/registry/artifact','TestArtifactFileIdentity')
for n,c in [('measured-k','k > MaxMeasuredK'),('runtime-pin','p.RuntimeHash != [32]byte(common.HexToHash(CodeHashHex))'),('compiler-pin','p.CompilerHash != CompilerHash()'),('rest-gas','p.RestGas < 1096500+1141500*k')]:guard(n,A,c,'evm/registry/artifact',T)
replace('profile-validity',A,'if err := p.Validate(); err != nil {','if err := p.Validate(); err != nil && false {','evm/registry/artifact',T)
A='core/epoch/format/b1.go'
guard('history-present',A,'h == nil || len(h.entries) == 0','core/epoch/format','TestB1AuthenticatedPrefixPreservesNativeBodiesWeightsAndActualStarts')
guard('history-prefix-freeze',A,'v.start > origin','core/epoch/format','TestB1AuthenticatedPrefixPreservesNativeBodiesWeightsAndActualStarts')
replace('signing-config-validity',A,'if err := cfg.Validate(); err != nil {','if err := cfg.Validate(); err != nil && false {','core/epoch/format','TestB1RefusesMissingOrChangedSuccessorConfiguration')
guard('genesis-only-legacy-policy',A,'v.epoch != h.entries[0].epoch || v.version != 1 || v.scheme != 1','core/epoch/format','TestB1MissingConfigurationNeverDefaultsToLegacy')
guard('member-key-width',A,'m == nil || len(m.SigKey) != 33','core/epoch/format','TestB1MissingConfigurationNeverDefaultsToLegacy')
replace('history-member-validity',A,'if err := e.Validate(); err != nil {','if err := e.Validate(); err != nil && false {','core/epoch/format','TestB1MissingConfigurationNeverDefaultsToLegacy')
guard('history-quorum-policy',A,'threshold != v.tb.QuorumThreshold','core/epoch/format','TestB1MissingConfigurationNeverDefaultsToLegacy')
guard('history-known-epoch',A,'len(out) == 0','core/epoch/format','TestB1AuthenticatedPrefixPreservesNativeBodiesWeightsAndActualStarts')
A='core/epoch/runtime/b1.go'
guard('runtime-present',A,'r == nil','core/epoch/runtime','TestB1RefusesIncompleteInterveningActivation')
guard('runtime-history-present',A,'h == nil','core/epoch/runtime','TestB1RefusesIncompleteInterveningActivation')
replace('all-intervening-installs-complete',A,'if err := r.Admit(e.Epoch); err != nil {','if err := r.Admit(e.Epoch); err != nil && false {','core/epoch/runtime','TestB1RefusesIncompleteInterveningActivation')
A='evm/registry/proof/b1.go'
for n,c,t in [('proof-context-and-count','s.r == nil || len(keys) != len(proofs) || len(keys) > 6+524*16','TestFreshB1FixedProofInvariants'),('proof-node-count','len(proof) > 64','TestB1StorageProofResourceGuardsBeforeTrieVerification'),('proof-node-bytes','len(node) > 1<<16','TestB1StorageProofResourceGuardsBeforeTrieVerification'),('proof-bytes','size > 1<<20','TestB1StorageProofResourceGuardsBeforeTrieVerification'),('aggregate-proof-bytes','total > 64<<20','TestB1StorageProofAggregateBound')]:guard(n,A,c,'evm/registry/proof',t)
A='evm/registry/proof/registryproof.go'
guard('literal-initialization',A,'(lay.version == FreshB1 && s.B1Initialized != 1)','evm/registry/proof','TestFreshB1FixedProofInvariants')
for n,c in [('network-nonzero','s.B1Network == 0'),('network-width','s.B1Network > 65535'),('window-measured','s.B1WCert >= 16'),('queue-head','s.B1Head > s.B1WCert'),('queue-count-nonzero','s.B1Count == 0'),('queue-count-cap','s.B1Count > s.B1WCert+1'),('profile-present','s.B1ProfileHash == (common.Hash{})')]:guard(n,A,c,'evm/registry/proof','TestB1OrdinaryParentHeadBound' if n == 'queue-head' else 'TestFreshB1FixedProofInvariants')
A='evm/rootinput/b1.go'
guard('pair-evidence-present',A,'c == nil || c.Authority == nil || !parent.Valid() || !o.Valid()','evm/registry/pairedadmission','TestPairRejectsMissingAuthorityAndParentProof')
replace('pair-profile-validity',A,'if err := b1registry.ValidateProfile(p); err != nil {','if err := b1registry.ValidateProfile(p); err != nil && false {','evm/registry/pairedadmission','TestPairRejectsMissingAuthorityAndParentProof')
guard('pair-parent-profile-binding',A,'f.Layout != registryproof.FreshB1 || f.B1Network != uint64(p.Network) || f.B1WCert != p.WCert || f.B1ProfileHash != common.Hash(profileHash) || origin.NetworkID != uint64(p.Network) || parent.VerifiedContext().RegistryCodeHash != common.Hash(p.RuntimeHash)','evm/registry/pairedadmission','TestPairRejectsMissingAuthorityAndParentProof')
guard('pair-history-root-binding',A,'h.Genesis() != p.RootGenesisID || h.Network() != uint64(p.Network)','evm/registry/pairedadmission','TestPairRechecksObservationUnderItsOwnRootCommittee')
replace('origin-live-interval',A,'if err = h.Ordinary(origin.RootEpoch, origin.RootRound); err != nil {','if err = h.Ordinary(origin.RootEpoch, origin.RootRound); err != nil && false {','evm/registry/pairedadmission','TestAuthenticatedSupersessionProjectsOnlySurvivingEpochs')
replace('own-root-committee',A,'if err = o.VerifyRootCommittee(committee.Projection()); err != nil {','if err = o.VerifyRootCommittee(committee.Projection()); err != nil && false {','evm/registry/pairedadmission','TestPairRechecksObservationUnderItsOwnRootCommittee')
guard('parent-tip-and-count',A,'uint64(len(expected)) != f.B1Count || f.B1Head > p.WCert || (!parent.Genesis() && f.OriginRootEpoch != expected[len(expected)-1].Epoch)','evm/registry/pairedadmission','TestParentCountClockAndHeightAreIndependentGates')
guard('proof-source-present',A,'c.Proofs == nil','evm/registry/pairedadmission','TestPairRejectsMissingAuthorityAndParentProof')
guard('parent-authority-exact-words',A,'got[i] != words[k]','evm/registry/pairedadmission','TestHonestBodyWithAttackerStorageIsRefused')
guard('block-height-overflow',A,'parent.Number() == math.MaxUint64','evm/registry/pairedadmission','TestParentCountClockAndHeightAreIndependentGates')
for n,c in [('replay-update-equality','!bytes.Equal(expected.Update, raw)'),('replay-hash-equality','!bytes.Equal(expected.Hash[:], hash)')]:guard(n,A,c,'evm/registry/pairedadmission','TestOwnPairDerivationAndExactReplay')
A='evm/rootinput/v2.go'
guard('shared-api-pair-required',A,'c.B1 == nil','evm/rootinput','TestFreshRootInputCannotBypassOwnPairAdmission')
guard('actual-companion-reservation',A,'other > c.B1.Profile.OtherCompanionBytes || uint64(len(b1Update)) > c.B1.Profile.CompanionBytes-other','evm/engineapi','TestB1ActualCompanionReservation')
replace('own-committee-uc-signature',A,'if err := o.uc.Verify(quorumweight.Checked(tb), crypto.SHA256, o.partition, shard, o.conf); err != nil {','if err := o.uc.Verify(quorumweight.Checked(tb), crypto.SHA256, o.partition, shard, o.conf); err != nil && false {','evm/registry/pairedadmission','TestPairRechecksObservationUnderItsOwnRootCommittee')
A='evm/engineapi/adapter.go';T='TestB1BuildSealsTheLocallyDerivedUpdate'
for n,c in [('sealed-job-gas','uint64(resp.ExecutionPayload.GasLimit) != a.verifier.B1.Profile.MaxGas'),('sealed-job-update','!bytes.Equal(resp.SealCompanion.B1Update, bc.b1Update)'),('sealed-job-input','!bytes.Equal(resp.SealCompanion.RootInput, bc.b1Input)'),('sealed-job-commitment','!bytes.Equal(resp.ExecutionPayload.ExtraData, bc.b1Commitment[:])'),('binding-gas','a.verifier.B1 != nil && uint64(payload.GasLimit) != a.verifier.B1.Profile.MaxGas'),('import-gas','a.verifier.B1 != nil && uint64(envelope.ExecutionPayload.GasLimit) != a.verifier.B1.Profile.MaxGas'),('import-update','!bytes.Equal(companion.B1Update, derived.B1Update)'),('import-root-input','!bytes.Equal(companion.RootInput, derived.Encoded)'),('quiet-block-gate','a.verifier != nil && a.verifier.B1 != nil')]:guard(n,A,c,'evm/engineapi',T)
A='evm/registry/genesis/b1.go';T='TestB1GenesisBindsRootProfileAndAllStorageWords'
guard('genesis-root-network-gas',A,'h == nil || h.Genesis() != p.RootGenesisID || h.Network() != uint64(p.Network) || config == nil || uint64(config.NetworkID) != uint64(p.Network) || evm.GasLimit != p.MaxGas','evm/registry/genesis',T)
guard('genesis-chain-id',A,'chain != p.ExecutionChainID','evm/registry/genesis',T)
replace('genesis-root-commitment','evm/registry/genesis/registrygenesis.go','g.RootGenesisID.Bytes(), g.B1ProfileHash.Bytes()','common.Hash{}.Bytes(), g.B1ProfileHash.Bytes()','evm/registry/genesis',T)
replace('genesis-profile-commitment','evm/registry/genesis/registrygenesis.go','g.RootGenesisID.Bytes(), g.B1ProfileHash.Bytes()','g.RootGenesisID.Bytes(), common.Hash{}.Bytes()','evm/registry/genesis',T)
A='evm/rootmodel/rootorigin_v2.go'; T='TestB1RootInputHasOneCommittedUpdateHash'
guard('root-input-hash-width',A,'ri.B1UpdateHash != nil && len(ri.B1UpdateHash) != 32','evm/rootmodel',T)
replace('root-input-hash-encoding',A,'if ri.B1UpdateHash != nil {','if false && ri.B1UpdateHash != nil {','evm/rootmodel',T)
A='evm/registry/proof/registryproof.go'
replace('fresh-slot-namespace',A,'if version == FreshB1 {','if false && version == FreshB1 {','evm/registry/proof','TestFreshB1FixedProofInvariants')
A='evm/registry/genesis/artifact.go';T='TestFreshB1ArtifactGuards'
guard('fresh-artifact-cannot-use-historical-loader',A,'a.b1 == nil','evm/registry/genesis',T)
replace('fresh-artifact-profile-validity',A,'if err := b1registry.ValidateProfile(a.b1.profile); err != nil {','if err := b1registry.ValidateProfile(a.b1.profile); err != nil && false {','evm/registry/genesis',T)
guard('fresh-artifact-runtime-pin',A,'a.CodeHash != common.Hash(a.b1.profile.RuntimeHash)','evm/registry/genesis',T)
A='evm/registry/genesis/b1.go';T='TestB1GenesisBindsRootProfileAndAllStorageWords'
replace('fresh-genesis-profile-validity',A,'if err := b1registry.ValidateProfile(p); err != nil {','if err := b1registry.ValidateProfile(p); err != nil && false {','evm/registry/genesis',T)
guard('genesis-prefix-single-entry',A,'len(entries) != 1','evm/registry/genesis',T)
guard('origin-config-present',A,'full == nil','evm/registry/genesis',T)
A='evm/registry/genesis/registrygenesis.go'
guard('allocation-gas-pin',A,'art.b1 != nil && evm.GasLimit != art.b1.profile.MaxGas','evm/registry/genesis',T)
replace('proof-query-ownership','evm/rootinput/b1.go','c.Proofs(ctx, parent, append([]common.Hash(nil), keys...))','c.Proofs(ctx, parent, keys)','evm/registry/pairedadmission','TestProofFetcherCannotRewriteAdmissionKeys')
A='evm/registry/artifact/artifact.go'
replace('artifact-runtime-metadata',A,'if json.Unmarshal(artifact, &a) != nil || a.Profile != "sealRegistry" || a.CodeHash != common.HexToHash(CodeHashHex) || crypto.Keccak256Hash(a.RuntimeBytecode) != a.CodeHash || a.OpenSelector != "0x724236c0" {','if decodeErr := json.Unmarshal(artifact, &a); false && (decodeErr != nil || a.Profile != "sealRegistry" || a.CodeHash != common.HexToHash(CodeHashHex) || crypto.Keccak256Hash(a.RuntimeBytecode) != a.CodeHash || a.OpenSelector != "0x724236c0") {','evm/registry/artifact','TestArtifactFileIdentity')
guard('artifact-slot-count',A,'len(names) != len(a.SlotKeys)','evm/registry/artifact','TestArtifactFileIdentity')
guard('artifact-slot-keys',A,'a.SlotKeys[i].Name != n || a.SlotKeys[i].Key != common.Hash(b1state.FixedSlot(n))','evm/registry/artifact','TestArtifactFileIdentity')
for n,c in [('retention-update','!bytes.Equal(envelope.SealCompanion.B1Update, input.B1Update)'),('retention-input','!bytes.Equal(envelope.SealCompanion.RootInput, input.Encoded)'),('retention-commitment','!bytes.Equal(payload.ExtraData, input.Commitment[:])')]:guard(n,'evm/engineapi/adapter.go',c,'evm/engineapi','TestB1BuildSealsTheLocallyDerivedUpdate')
replace('bootstrap-parent-clock','evm/rootinput/b1.go','if parent.Genesis() {','if false && parent.Genesis() {','evm/registry/pairedadmission','TestBootstrapInstallsAuthorityBeforeOperationalClock')
replace('export-entry-validity','evm/registry/projection/storage.go','if err := e.Validate(); err != nil {','if err := e.Validate(); err != nil && false {','evm/registry/pairedadmission','TestEntryStorageRefusesInvalidAuthorityEntry')
guard('fresh-allocation-config-required','evm/registry/genesis/registrygenesis.go','art.b1 == nil','evm/registry/genesis','TestFreshB1ArtifactGuards')
guard('authority-capability-present','internal/b1authority/source.go','s == nil || s.history == nil','internal/b1authority','TestUnavailableCapabilityCannotGrantAuthority')
guard('proof-layout-selector','evm/registry/parentwitness/wire.go','r.Context.Layout > registryproof.FreshB1','evm/registry/parentwitness','TestRegistryLayoutIsCarriedIntoTheProofContextAndNeverDroppedOnTheWire')
# Error propagation / duplicated defense guards can be dominated. Record honestly.
if len(sys.argv)>1:cases=[c for c in cases if c[0] in sys.argv[1:]]
env=os.environ.copy();assert env['GOCACHE'].startswith('/private/tmp/')
# Always verify the named tests on restored sources first; a broken baseline
# must never count as a killed mutation.
baseline = subprocess.run(['go', 'test', '-p', '4', *sorted({'./'+c[4] for c in cases}), '-run', '^('+'|'.join(sorted({c[5] for c in cases}))+')$', '-count=1', '-timeout', '3m'], cwd=root, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
print(baseline.stdout, flush=True)
if baseline.returncode != 0: raise SystemExit('Guard audit baseline failed; no mutations applied')
results=[]
for name,file,old,new,pkg,test in cases:
 p=root/file;original=p.read_text()
 if original.count(old)!=1:raise RuntimeError(f'{name}: occurrences={original.count(old)}')
 try:
  p.write_text(original.replace(old,new))
  r=subprocess.run(['go','test','-p','4','./'+pkg,'-run','^'+test+'$','-count=1','-timeout','3m'],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  killed=r.returncode!=0 and '--- FAIL: '+test.split('/')[0] in r.stdout
  result=dict(guard=name,file=file,test=test,exit=r.returncode,killed=killed,output=r.stdout)
  results.append(result);print(name, 'KILLED' if killed else ('SURVIVED' if r.returncode == 0 else 'BUILD ERROR'),flush=True)
 finally:p.write_text(original)
 pathlib.Path(os.environ.get('B1_MUTATION_RESULTS', '/private/tmp/b1pr1b-manual-mutations.json')).write_text(json.dumps(results,indent=2))
print(f'{sum(r["killed"] for r in results)}/{len(results)} caught',flush=True)
