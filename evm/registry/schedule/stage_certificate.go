package vrschedule

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
)

// AdmitStageCertificate verifies the whole certificate before retaining any of
// its evidence. Unlike individual messages, it can recover a committed view
// outside the ordinary stage window. Grace is consulted only when proposing.
func (s *Service) AdmitStageCertificate(c CertifiedStage) error {
	if err := (handoffview.RuleSupportEvidence{KReadiness: c.KReadiness}).Check(); err != nil {
		return err
	}
	s.mu.Lock()
	st := s.cur
	if st == nil || !bytes.Equal(c.Certificate.Assembly.IntentDigest, st.digest[:]) || len(c.KReadiness) > len(s.k) {
		s.mu.Unlock()
		return ErrRecord
	}
	view, basis := st.view, st.basisVer
	h := planInput{st: st, sch: s.sch, tab: s.tab, k: s.k, kr: c.KReadiness}
	s.mu.Unlock()

	p, err := s.verifyStagePlan(c, h, view)
	if err != nil {
		return err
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
	if s.cur != st || st.basisVer != basis || !st.matchesOrderedBody(id) {
		return fmt.Errorf("%w: the certificate's committed basis changed", ErrRecord)
	}
	vs := st.views[slot]
	differentAssembly := vs != nil && vs.assembly != nil && !bytes.Equal(vs.assembly.Candidate, c.Certificate.Assembly.Candidate)
	keep := s.preferCertificateLocked(st, p, supportErr == nil)
	if differentAssembly && !keep {
		// If another complete plan is preferred, keep its collector intact.
		// The committed handoff can select this certificate by body ID later.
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
	return nil
}

func (s *Service) verifyStagePlan(c CertifiedStage, h planInput, view uint64) (PreparePlan, error) {
	if s.cfg.ProjectReadiness == nil {
		return PreparePlan{}, ErrRecord
	}
	st := h.st
	p, err := verifyPlan(st.d, st.incumbents, view, c.Certificate, s.cfg.ProjectReadiness)
	if err != nil {
		return PreparePlan{}, err
	}
	for i, m := range p.readiness.Members {
		if err := vradmit.VerifySuccessorSupport(h.sch, st.d.RootEpoch+1, st.d.Intent.Network, h.tab, m, c.Certificate.Readiness[i].Commitments); err != nil {
			return PreparePlan{}, err
		}
	}
	return p, nil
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
