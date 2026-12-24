package structural

import "fmt"

// Limits from D3 (file, scalar, depth, events) and D3.5 (integers).
const (
	MaxFile   = 65536
	MaxScalar = 4096
	MaxDepth  = 16
	MaxEvents = 2048
	MaxInt    = 1<<53 - 1
)

// Reject is a fail-closed outcome: a reason code plus a location (a line, byte offset or JSON pointer).
// It never carries an input value (A10).
type Reject struct {
	Code  string
	Where string
}

func (r *Reject) Error() string { return r.Code + " (" + r.Where + ")" }

func rejectf(code, format string, args ...any) *Reject {
	return &Reject{Code: code, Where: fmt.Sprintf(format, args...)}
}
