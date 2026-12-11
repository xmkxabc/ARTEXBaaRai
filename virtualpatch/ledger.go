package virtualpatch

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Decision is the verdict recorded for a rule. The vocabulary is fixed so a
// later reader can answer "who decided this, and on what evidence" in one
// lookup.
type Decision string

const (
	DecisionApprove Decision = "APPROVE"
	DecisionReject  Decision = "REJECT"
	DecisionDefer   Decision = "DEFER"
)

// LedgerEntry is one signed-off decision about one rule.
type LedgerEntry struct {
	Time     time.Time `json:"time"`
	Round    int       `json:"round"`
	RuleID   string    `json:"rule_id"`
	Decision Decision  `json:"decision"`
	Reviewer string    `json:"reviewer"`
	Note     string    `json:"note,omitempty"`
}

// Ledger is an append-only decision log. In the automated loop the reviewer is
// the shadow gate; a manual batch can name a human instead.
type Ledger struct {
	mu sync.Mutex
	w  io.Writer
}

// NewLedger writes entries as JSON lines to w. A nil writer discards them.
func NewLedger(w io.Writer) *Ledger { return &Ledger{w: w} }

// Record appends one entry.
func (l *Ledger) Record(e LedgerEntry) error {
	if l == nil || l.w == nil {
		return nil
	}
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.Reviewer == "" {
		e.Reviewer = "shadow-gate"
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	_, err = l.w.Write(append(line, '\n'))
	return err
}
