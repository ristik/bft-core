import os, pathlib, subprocess, json
root=pathlib.Path(__file__).resolve().parents[2]
# Disable one independent guard at a time, run its named negative test, restore. b1state guards only: the b1ref reference's own guards are mutation-checked by its owner.
cases=[
 ('member-bounds','evm/registry/projection/types.go','len(e.Members) == 0 || len(e.Members) > MaxMembers','false','./evm/registry/projection','TestMembersIsolatedRefusals'),
 ('member-identity','evm/registry/projection/types.go','len(m.NodeID) == 0 || len(m.NodeID) > MaxNodeIDBytes || !utf8.ValidString(m.NodeID) || (i > 0 && bytes.Compare([]byte(e.Members[i-1].NodeID), []byte(m.NodeID)) >= 0) || seen[m.Key] || m.Weight == 0','false && (i>0 || seen[m.Key] || bytes.Compare(nil,nil)>0 || !utf8.ValidString(m.NodeID))','./evm/registry/projection','TestMembersIsolatedRefusals'),
 ('weight-overflow','evm/registry/projection/types.go','math.MaxUint64-total < m.Weight','false && math.MaxUint64==0','./evm/registry/projection','TestMembersIsolatedRefusals'),
 ('entry-identities','evm/registry/projection/types.go','e.BodyKind < 1 || e.BodyKind > 3 || e.BodyID == ([32]byte{}) || e.SigningConfigHash == ([32]byte{}) || (e.SigningScheme != 1 && e.SigningScheme != 2)','false','./evm/registry/projection','TestMembersIsolatedRefusals'),
 ('entry-activation','evm/registry/projection/types.go','(e.BodyKind == 1 && e.ActivationCommitID != ([32]byte{})) || (e.BodyKind != 1 && e.ActivationCommitID == ([32]byte{}))','false','./evm/registry/projection','TestMembersIsolatedRefusals'),
 ('entry-interval','evm/registry/projection/types.go','e.End != nil && *e.End <= e.Start','false','./evm/registry/projection','TestMembersIsolatedRefusals'),
 ('profile-pins','evm/registry/projection/profile.go','p.Network == 0 || p.RootGenesisID == ([32]byte{}) || p.ExecutionChainID == 0 || p.RuntimeHash == ([32]byte{}) || p.CompilerHash == ([32]byte{}) || p.RestGas == 0 || p.GenesisUCTime == 0 || !p.validHook() || p.DeltaEV >= p.DeltaHold || p.MaxEpochsPerUpdate < MinEpochsPerUpdate','false','./evm/registry/projection','TestProfileRefusalsAndCapacity'),
 ('profile-capacity','evm/registry/projection/profile.go','p.SystemGas < required || p.OrdinaryCapacity == 0 || p.SystemGas > p.MaxGas || p.ForcedGas > p.MaxGas-p.SystemGas || p.OrdinaryCapacity != p.MaxGas-p.SystemGas-p.ForcedGas','false && required==0','./evm/registry/projection','TestProfileRefusalsAndCapacity'),
 ('profile-transport','evm/registry/projection/profile.go','p.OtherCompanionBytes > p.CompanionBytes || c > p.CompanionBytes-p.OtherCompanionBytes','false && c==0','./evm/registry/projection','TestProfileRefusalsAndCapacity'),
 ('scan-debit','evm/registry/projection/codec.go','scanGas > budget','false','./evm/registry/projection','TestUpdateStagedDebitAndCanonical'),
 ('member-debit','evm/registry/projection/codec.go','members > (budget-scanGas)/1000','false','./evm/registry/projection','TestUpdateStagedDebitAndCanonical'),
 ('origin-tail','evm/registry/projection/codec.go','tail.End != nil || tail.Epoch != u.OriginEpoch','false && tail.Epoch==0','./evm/registry/projection','TestUpdateStagedDebitAndCanonical'),
 ('system-budget','evm/registry/projection/profile.go','admit > budget || open > budget-admit || imp > budget-admit-open || finalize > budget-admit-open-imp || hooks > budget-admit-open-imp-finalize','false','./evm/registry/projection','TestUpdateStagedDebitAndCanonical'),
]
cases.extend([
 ('append-start-increasing','evm/registry/projection/registry.go','if e.Start <= tip.Start {','if false {','./evm/registry/projection','TestAppendGuards'),
 ('append-closes-usable','evm/registry/projection/registry.go','if r.Ready && r.Tip == r.U && e.Start <= r.O {','if false {','./evm/registry/projection','TestAppendGuards'),
 ('origin-epoch-regression','evm/registry/projection/registry.go','if epoch < r.U {','if false {','./evm/registry/projection','TestWriteSideGuardsEachFireAlone'),
 ('origin-round-regression','evm/registry/projection/registry.go','if round < r.O {','if false {','./evm/registry/projection','TestWriteSideGuardsEachFireAlone'),
 ('origin-before-start','evm/registry/projection/registry.go','if round < target.Start {','if false {','./evm/registry/projection','TestWriteSideGuardsEachFireAlone'),
 ('origin-at-or-after-end','evm/registry/projection/registry.go','if target.End != nil && round >= *target.End {','if false {','./evm/registry/projection','TestWriteSideGuardsEachFireAlone'),
 ('first-origin-before-genesis','evm/registry/projection/registry.go','} else if epoch < r.Genesis {','} else if false {','./evm/registry/projection','TestWriteSideGuardsEachFireAlone'),
 ('admit-inner-end-continuity','evm/registry/projection/codec.go','e.Epoch != prev.Epoch+1 || prev.End == nil || *prev.End != e.Start','e.Epoch != prev.Epoch+1','./evm/registry/projection','TestAdmitRequiresEachInnerEntryToEndWhereItsSuccessorStarts'),
 ('parent-registry-ready-on-tip','evm/registry/projection/registry.go','if u != tip {','if false {','./evm/registry/projection','TestParentRegistryRefusesAReadyParentBehindItsTip'),
 ('derive-absence-proof','evm/rootinput/b1.go','expected[common.Hash(b1state.EntrySlot(e.Epoch, 0))] = common.Hash{}','_ = e','./evm/registry/pairedadmission','TestDeriveRequiresEveryNewEntryToBeProvenAbsent'),
 ('origin-beyond-imported-tip','evm/registry/projection/registry.go','target, ok := r.entries[epoch]','target, ok := r.entries[epoch]; ok = true','./evm/registry/projection','TestWriteSideGuardsEachFireAlone'),
 ('imported-usable-mismatch','evm/registry/projection/registry.go','if next.Ready && next.U != next.Tip {','if false {','./evm/registry/projection','TestSpanTwoUpdateInstallsBothOrNeither'),
 ('epochs-per-update','evm/registry/projection/registry.go','if uint64(len(u.NewEntries)) > b {','if false {','./evm/registry/projection','TestSpanTwoUpdateInstallsBothOrNeither'),
 ('append-successor','evm/registry/projection/registry.go','if e.Epoch != r.Tip+1 {','if false {','./evm/registry/projection','TestAppendGuards'),
 ('parent-tip-binding','evm/registry/projection/registry.go','if u.PriorTipEpoch != r.Tip {','if false {','./evm/registry/projection','TestAppendGuards'),
 ('member-point','evm/registry/projection/types.go','if _, err := ethcrypto.DecompressPubkey(m.Key[:]); err != nil {','if _, err := ethcrypto.DecompressPubkey(m.Key[:]); err != nil && false {','./evm/registry/projection','TestMembersIsolatedRefusals/invalid-point'),
 ('candidate-bindings','evm/registry/projection/types.go','u.ParentHash != b.ParentHash || u.BlockNumber != b.BlockNumber || u.OriginEpoch != b.OriginEpoch || u.OriginRound != b.OriginRound || u.OriginIdentity != b.OriginIdentity','false','./evm/registry/projection','TestExactCandidateBindings'),
])
env=os.environ.copy();env['GOCACHE']=os.environ['GOCACHE'] # require the caller's private cache
results=[]
for name,file,old,new,pkg,test in cases:
 p=root/file;original=p.read_text()
 if original.count(old)!=1:raise RuntimeError(f'{name}: occurrence count {original.count(old)}')
 try:
  p.write_text(original.replace(old,new))
  r=subprocess.run(['go','test',pkg,'-run','^'+test+'$','-count=1','-timeout','2m'],cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  output=r.stdout
  killed=r.returncode!=0 and '--- FAIL: '+test.split('/')[0] in output
  result={'guard':name,'test':test,'exit':r.returncode,'killed':killed,'output':output}
  results.append(result);print(name, 'KILLED' if killed else 'SURVIVED/BUILD ERROR',flush=True)
 finally:p.write_text(original)
pathlib.Path('/private/tmp/b1pr1-manual-mutations.json').write_text(json.dumps(results,indent=2))
if not all(r['killed'] for r in results):raise SystemExit(1)
