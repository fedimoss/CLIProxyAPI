package auth

import "testing"

func TestDBStatusForAuthReadsPersistedMetadata(t *testing.T) {
	tests := []struct {
		name     string
		auth     *Auth
		expected int
	}{
		{name: "nil", auth: nil, expected: DBStatusActive},
		{name: "explicit db status", auth: &Auth{DBStatus: DBStatusQuotaLimited}, expected: DBStatusQuotaLimited},
		{name: "metadata number", auth: &Auth{Metadata: map[string]any{"db_status": float64(DBStatusQuotaLimited)}}, expected: DBStatusQuotaLimited},
		{name: "metadata string", auth: &Auth{Metadata: map[string]any{"db_status": "2"}}, expected: DBStatusDisabled},
		{name: "disabled fallback", auth: &Auth{Disabled: true}, expected: DBStatusDisabled},
		{name: "active fallback", auth: &Auth{Status: StatusActive}, expected: DBStatusActive},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			if got := DBStatusForAuth(testCase.auth); got != testCase.expected {
				t.Fatalf("DBStatusForAuth() = %d, want %d", got, testCase.expected)
			}
		})
	}
}
