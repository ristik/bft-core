package vrschedule

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-go-base/types"
)

// AdmitStageCertificate verifies the whole certificate before retaining any of
// its evidence. Unlike individual messages, it can recover a committed view
// outside the ordinary stage window. Grace is consulted only when proposing.
func (s *Service) AdmitStageCertificate(c CertifiedStage) error {
	return s.admitStageCertificate(c, false)
}

// admittedPrepareStage remembers exactly the committed evidence already admitted
// for a held plan on the same support basis.
type admittedPrepareStage struct {
	digest [32]byte
	basis  uint64
	held   *PreparePlan
}

func (s *Service) admitStageCertificate(c CertifiedStage, fromPrepare bool) error {
	project := s.cfg.ProjectReadiness
	if project == nil {
		return ErrRecord
	}
	if len(c.Witness) > maxPrepareCompanionSize || len(c.Fresh) > 0 && len(c.Witness) == 0 {
		return ErrRecord
	}
	if err := (handoffview.RuleSupportEvidence{Fresh: c.Fresh, KReadiness: c.KReadiness}).Check(); err != nil {
		return err
	}
	var digest [32]byte
	if fromPrepare {
		raw, err := types.Cbor.Marshal(c)
		if err != nil {
			return err
		}
		digest = sha256.Sum256(raw)
	}
	s.mu.Lock()
	st := s.cur
	if st == nil || !bytes.Equal(c.Certificate.Assembly.IntentDigest, st.digest[:]) || len(c.KReadiness) > len(s.k) {
		s.mu.Unlock()
		return ErrRecord
	}
	parent, root, preparedBody := st.frozenParent, st.frozenRoot, st.preparedBody
	if len(c.Witness) != 0 && (!st.prepared || parent == ([32]byte{}) || root == ([32]byte{}) || preparedBody == ([32]byte{})) {
		s.mu.Unlock()
		return ErrRecord
	}
	if fromPrepare && st.prepared && st.iret != nil &&
		st.preparedStage == (admittedPrepareStage{digest: digest, basis: st.basisVer, held: st.iret}) {
		s.mu.Unlock()
		return nil
	}
	view, basis := st.view, st.basisVer
	h := planInput{st: st, sch: s.sch, tab: s.tab, k: s.k, kr: c.KReadiness}
	s.mu.Unlock()

	p, err := verifyPlan(st.d, st.incumbents, view, c.Certificate, project)
	if err != nil {
		return err
	}
	if len(c.Witness) != 0 {
		if p.Body.Identity() != preparedBody || s.cfg.VerifyPrepareWitness == nil {
			return ErrRecord
		}
		if err := s.cfg.VerifyPrepareWitness(c.Witness, root, p.Result); err != nil {
			return err
		}
		p.prepared = &prepareMaterial{parent: parent, root: root, fresh: c.Fresh, witness: c.Witness}
	}
	for i, m := range p.readiness.Members {
		if err := vradmit.VerifySuccessorSupport(h.sch, st.d.RootEpoch+1, st.d.Intent.Network, h.tab, m, c.Certificate.Readiness[i].Commitments); err != nil {
			return err
		}
	}
	h.plan = p
	_, supportErr := planWithSupport(h)
	if supportErr != nil && !errors.Is(supportErr, vradmit.ErrSupportWait) {
		return supportErr
	}

	slot, id := c.Certificate.Assembly.Slot, p.Body.Identity()
	s.mu.Lock()
	defer func() {
		s.mu.Unlock()
		s.refreshLeaderPlan()
	}()
	if s.cur != st || st.basisVer != basis || !st.matchesPreparedBody(id) ||
		p.prepared != nil && (!st.prepared || st.frozenParent != parent || st.frozenRoot != root || st.preparedBody != preparedBody) {
		return fmt.Errorf("%w: the certificate's committed basis changed", ErrRecord)
	}
	vs := st.views[slot]
	differentAssembly := vs != nil && vs.assembly != nil && !bytes.Equal(vs.assembly.Candidate, c.Certificate.Assembly.Candidate)
	withPrepare := supportErr == nil && p.prepared != nil && (fromPrepare || st.iret == nil || st.iret.prepared == nil)
	keep := withPrepare || s.preferCertificateLocked(st, p, supportErr == nil)
	if differentAssembly && !keep {
		// If another complete plan is preferred, keep its collector intact.
		// A later committed Prepare can select this certificate by body ID.
		return nil
	}
	if !keep && !s.holdsQuorumView(st, slot) {
		return nil
	}
	vs, err = s.keepCertifiedView(st, p, c.KReadiness)
	if err != nil {
		return err
	}
	vs.tried = false
	st.supportVer++
	if keep {
		s.retainPlanLocked(st, p)
	}
	if fromPrepare && st.prepared {
		st.preparedStage = admittedPrepareStage{digest: digest, basis: basis, held: st.iret}
	}
	return nil
}

func (s *Service) keepCertifiedView(st *intentState, p PreparePlan, k []handoffview.Readiness) (*viewState, error) {
	a := p.Certificate.Assembly
	at, err := encodeAssembly(a)
	if err != nil {
		return nil, err
	}
	vs := st.viewOf(a.Slot)
	if vs.assembly != nil && !bytes.Equal(vs.assembly.Candidate, a.Candidate) {
		s.equivocated(vs, handoffview.Assembler(st.order, a.Slot), a.Slot, vs.assemblyAt, at)
		// These envelopes bind the displaced body. Keep the conflict evidence
		// and intake limits, and start this collector with the certified set.
		clear(vs.readiness)
		clear(vs.kready)
		clear(vs.encodings)
	} else if vs.assembly != nil {
		// The receipt context names the same candidate and view. Keep the
		// already recorded assembly and its equivocation bytes.
		at, a = vs.assemblyAt, *vs.assembly
	}
	vs.assembly, vs.assemblyAt, vs.body, vs.bodyID = &a, at, p.Body, p.Body.Identity()
	vs.candidate = sha256.Sum256(a.Candidate)
	st.provedAll = true
	for i, m := range p.readiness.Members {
		r := p.Certificate.Readiness[i]
		if _, ok := vs.readiness[m.RootNodeID]; !ok {
			vs.readiness[m.RootNodeID] = r
			enc, _ := r.Encode() // the certificate verified the envelope encoding
			vs.encodings[readinessKey{root: m.RootNodeID, binding: rulesupport.BindingRef(m)}] = enc
		}
	}
	for _, r := range k {
		id, _ := handoffview.KReadinessStakingID(r) // authenticated by planWithSupport
		for _, member := range s.k {
			if bytes.Equal(member.StakingID, id) {
				key := readinessKey{root: member.RootNodeID, binding: rulesupport.BindingRef(member)}
				vs.kready[key] = r
				if _, exists := vs.encodings[key]; !exists {
					vs.encodings[key], _ = r.Encode() // the evidence verified the envelope encoding
				}
				break
			}
		}
	}
	return vs, nil
}

const maxPrepareCompanionSize = 1 << 20 // the executor's limit on an inline Prepare companion

// RegistryPrepareStage extracts the certificate, support and proof from an executed registry Prepare.
// Operator recovery companions have no registry certificate.
func RegistryPrepareStage(raw []byte) *CertifiedStage {
	if len(raw) == 0 || len(raw) > maxPrepareCompanionSize {
		return nil
	}
	f, err := handoffview.DecodeFreezeV5(raw)
	if err != nil {
		return nil
	}
	return &CertifiedStage{Certificate: f.Certificate, KReadiness: f.RuleSupport.KReadiness, Fresh: f.RuleSupport.Fresh, Witness: f.Witness}
}
