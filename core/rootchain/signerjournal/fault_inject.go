//go:build custodyfaults

package signerjournal

// FailFaultWrites makes the transaction of every later fault write of this journal (Fault, RetryFault) fail before it commits, with err, until
// it is called with nil. It exists only in builds with the custodyfaults tag: the tests of the journal's callers see a fault that could not be
// recorded only this way, and no production build can set it.
func (j *Journal) FailFaultWrites(err error) {
	if err == nil {
		j.faultWriteFailure.Store(nil)
		return
	}
	fail := func() error { return err }
	j.faultWriteFailure.Store(&fail)
}
