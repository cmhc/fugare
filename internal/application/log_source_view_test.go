package application

import (
	"reflect"
	"testing"

	"github.com/fugare/fugare/internal/protocol"
)

func TestLogSourceView(t *testing.T) {
	sources := []protocol.LogSource{
		{Type: protocol.LogSourceTypeFile, Path: "/var/log/nginx/access.log", Format: "auto"},
	}
	other := []protocol.LogSource{
		{Type: protocol.LogSourceTypeJournald, Unit: "nginx.service"},
	}

	cases := []struct {
		name   string
		server Server
		want   LogSourceView
	}{
		{
			name: "unsupported takes priority",
			server: Server{
				ID:                  "srv-unsupported",
				Online:              true,
				LogSourcesSupported: false,
				// Even with a desired revision and a matching report, an
				// unsupported agent stays unsupported.
				LogSourcesDesiredRevision:   2,
				LogSourcesDesired:           sources,
				LogSourcesReportedRevision:  2,
				LogSourcesReportedStatus:    protocol.LogSourcesStatusFailed,
				LogSourcesReportedManaged:   true,
				LogSourcesReportedSources:   other,
				LogSourcesReportedErrorCode: protocol.ErrCodeValidationError,
				LogSourcesReportedError:     "nope",
			},
			want: LogSourceView{
				ServerID:         "srv-unsupported",
				Supported:        false,
				Online:           true,
				State:            LogSourceStateUnsupported,
				DesiredRevision:  2,
				DesiredSources:   sources,
				ReportedRevision: 2,
				ReportedStatus:   protocol.LogSourcesStatusFailed,
				ErrorCode:        protocol.ErrCodeValidationError,
				Error:            "nope",
				EffectiveManaged: true,
				EffectiveSources: other,
			},
		},
		{
			name: "unmanaged when no desired revision",
			server: Server{
				ID:                        "srv-unmanaged",
				Online:                    true,
				LogSourcesSupported:       true,
				LogSourcesDesiredRevision: 0,
				LogSourcesDesired:         nil,
				LogSourcesReportedSources: sources,
			},
			want: LogSourceView{
				ServerID:         "srv-unmanaged",
				Supported:        true,
				Online:           true,
				State:            LogSourceStateUnmanaged,
				DesiredSources:   []protocol.LogSource{},
				EffectiveSources: sources,
			},
		},
		{
			name: "pending when reported revision is stale",
			server: Server{
				ID:                          "srv-pending",
				Online:                      true,
				LogSourcesSupported:         true,
				LogSourcesDesiredRevision:   2,
				LogSourcesDesired:           sources,
				LogSourcesReportedRevision:  1,
				LogSourcesReportedStatus:    protocol.LogSourcesStatusFailed,
				LogSourcesReportedManaged:   true,
				LogSourcesReportedSources:   other,
				LogSourcesReportedErrorCode: protocol.ErrCodeValidationError,
				LogSourcesReportedError:     "older revision failed",
			},
			want: LogSourceView{
				ServerID:         "srv-pending",
				Supported:        true,
				Online:           true,
				State:            LogSourceStatePending,
				DesiredRevision:  2,
				DesiredSources:   sources,
				ReportedRevision: 1,
				ReportedStatus:   protocol.LogSourcesStatusFailed,
				ErrorCode:        protocol.ErrCodeValidationError,
				Error:            "older revision failed",
				EffectiveManaged: true,
				EffectiveSources: other,
			},
		},
		{
			name: "pending when applied report is not managed",
			server: Server{
				ID:                         "srv-pending-unmanaged-report",
				Online:                     false,
				LogSourcesSupported:        true,
				LogSourcesDesiredRevision:  1,
				LogSourcesDesired:          sources,
				LogSourcesReportedRevision: 1,
				LogSourcesReportedStatus:   protocol.LogSourcesStatusApplied,
				LogSourcesReportedManaged:  false,
				LogSourcesReportedSources:  nil,
			},
			want: LogSourceView{
				ServerID:         "srv-pending-unmanaged-report",
				Supported:        true,
				Online:           false,
				State:            LogSourceStatePending,
				DesiredRevision:  1,
				DesiredSources:   sources,
				ReportedRevision: 1,
				ReportedStatus:   protocol.LogSourcesStatusApplied,
				EffectiveManaged: false,
				EffectiveSources: []protocol.LogSource{},
			},
		},
		{
			name: "failed when reported failed matches desired revision",
			server: Server{
				ID:                          "srv-failed",
				Online:                      true,
				LogSourcesSupported:         true,
				LogSourcesDesiredRevision:   1,
				LogSourcesDesired:           sources,
				LogSourcesReportedRevision:  1,
				LogSourcesReportedStatus:    protocol.LogSourcesStatusFailed,
				LogSourcesReportedManaged:   false,
				LogSourcesReportedSources:   other,
				LogSourcesReportedErrorCode: protocol.ErrCodeValidationError,
				LogSourcesReportedError:     "invalid managed source",
			},
			want: LogSourceView{
				ServerID:         "srv-failed",
				Supported:        true,
				Online:           true,
				State:            LogSourceStateFailed,
				DesiredRevision:  1,
				DesiredSources:   sources,
				ReportedRevision: 1,
				ReportedStatus:   protocol.LogSourcesStatusFailed,
				ErrorCode:        protocol.ErrCodeValidationError,
				Error:            "invalid managed source",
				EffectiveManaged: false,
				EffectiveSources: other,
			},
		},
		{
			name: "applied when matching applied report is managed",
			server: Server{
				ID:                         "srv-applied",
				Online:                     true,
				LogSourcesSupported:        true,
				LogSourcesDesiredRevision:  3,
				LogSourcesDesired:          sources,
				LogSourcesReportedRevision: 3,
				LogSourcesReportedStatus:   protocol.LogSourcesStatusApplied,
				LogSourcesReportedManaged:  true,
				LogSourcesReportedSources:  other,
			},
			want: LogSourceView{
				ServerID:         "srv-applied",
				Supported:        true,
				Online:           true,
				State:            LogSourceStateApplied,
				DesiredRevision:  3,
				DesiredSources:   sources,
				ReportedRevision: 3,
				ReportedStatus:   protocol.LogSourcesStatusApplied,
				EffectiveManaged: true,
				EffectiveSources: other,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := BuildLogSourceView(tc.server)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("BuildLogSourceView() =\n%+v\nwant\n%+v", got, tc.want)
			}
			if got.DesiredSources == nil || got.EffectiveSources == nil {
				t.Fatalf("nil log source slices in view: %+v", got)
			}
		})
	}
}
