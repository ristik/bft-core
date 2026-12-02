package vrschema

// Gas pricing inputs of the import (ureth records.rs): the admission charge is 2000 + 16 * companionBytes + 1000 * entries, the
// companion is at most 16384 bytes and 32 entries, and the execution bound IMPORT_EXECUTION_GAS is measured on 32 nine-word records.
// Kinds 6 to 9 are at most 7 words, so neither bound moves. VR's own per-record work is HookRecordGas (design section 3.3.4), measured by
// VT-02.
const (
	ImportScanBaseGas  = 2_000
	ImportScanByteGas  = 16
	ImportEntryGas     = 1_000
	ImportMaxBytes     = 16_384
	ImportMaxEntries   = 32
	ImportMaxWordsSeen = 9
)
