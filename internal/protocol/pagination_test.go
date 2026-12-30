package protocol

import "testing"

func TestPaginationDefaultsAndMaxima(t *testing.T) {
	cases := []struct {
		name     string
		def, max int
		wantDef  int
		wantMax  int
	}{
		{"audit", DefaultAuditLimit, MaxAuditLimit, 50, 200},
		{"events", DefaultEventLimit, MaxEventLimit, 50, 200},
		{"decisions", DefaultDecisionLimit, MaxDecisionLimit, 50, 200},
		{"drafts", DefaultDraftLimit, MaxDraftLimit, 50, 200},
	}
	for _, tc := range cases {
		if tc.def != tc.wantDef || tc.max != tc.wantMax {
			t.Errorf("%s limits = (%d, %d), want (%d, %d)", tc.name, tc.def, tc.max, tc.wantDef, tc.wantMax)
		}
	}
}
