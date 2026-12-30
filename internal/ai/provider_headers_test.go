package ai

import (
	"net/http"
	"testing"
)

func TestProviderSessionHeaders(t *testing.T) {
	cases := []struct {
		name       string
		baseURL    string
		header     string
		wantUA     string
		wantHeader bool
	}{
		{
			name:       "opencode go",
			baseURL:    "https://opencode.ai/inference/go/openai/v1",
			header:     openCodeSessionHeader,
			wantUA:     "fugare-center",
			wantHeader: true,
		},
		{
			name:       "command code",
			baseURL:    "https://api.commandcode.ai/provider/v1",
			header:     commandCodeSessionHeader,
			wantHeader: true,
		},
		{
			name:       "unrelated provider",
			baseURL:    "https://api.openai.com/v1",
			header:     openCodeSessionHeader,
			wantHeader: false,
		},
	}

	var previous string
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(Config{BaseURL: tc.baseURL, Model: "m"}, newFakeBackend())
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if client.sessionID == "" {
				t.Fatal("sessionID is empty")
			}
			req, err := http.NewRequest(http.MethodPost, tc.baseURL+"/chat/completions", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			client.applyProviderHeaders(req)
			got := req.Header.Get(tc.header)
			if tc.wantHeader {
				if got == "" || got != client.sessionID {
					t.Fatalf("%s = %q, want %q", tc.header, got, client.sessionID)
				}
			} else if got != "" {
				t.Fatalf("%s = %q, want empty", tc.header, got)
			}
			if tc.wantUA != "" && req.Header.Get("User-Agent") != tc.wantUA {
				t.Fatalf("User-Agent = %q, want %q", req.Header.Get("User-Agent"), tc.wantUA)
			}
			if tc.wantHeader {
				if previous != "" && got == previous {
					t.Fatalf("session id %q reused across clients", got)
				}
				previous = got
			}
		})
	}
}
