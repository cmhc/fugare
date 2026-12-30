package api

import (
	"encoding/json"
	"os"
	"testing"
)

func TestErrorModelMatchesSharedContract(t *testing.T) {
	data, err := os.ReadFile("../../contracts/go-js-contract.json")
	if err != nil {
		t.Fatalf("read shared contract: %v", err)
	}
	var contract struct {
		APIErrors struct {
			Statuses map[string]string `json:"statuses"`
		} `json:"apiErrors"`
	}
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatalf("decode shared contract: %v", err)
	}
	if len(contract.APIErrors.Statuses) == 0 {
		t.Fatal("shared contract has no apiErrors.statuses")
	}
	for code, statusName := range contract.APIErrors.Statuses {
		want, ok := httpStatusByName[statusName]
		if !ok {
			t.Fatalf("contract status %q for %s is not a known http status", statusName, code)
		}
		got, ok := errorCodeHTTPStatus[code]
		if !ok {
			t.Errorf("errorCodeHTTPStatus missing contract code %s", code)
			continue
		}
		if got != want {
			t.Errorf("errorCodeHTTPStatus[%s] = %d, contract wants %d (%s)", code, got, want, statusName)
		}
	}
	for code := range errorCodeHTTPStatus {
		if _, ok := contract.APIErrors.Statuses[code]; !ok {
			t.Errorf("errorCodeHTTPStatus has code %s not in shared contract", code)
		}
	}
}

var httpStatusByName = map[string]int{
	"StatusBadRequest":          400,
	"StatusUnauthorized":        401,
	"StatusForbidden":           403,
	"StatusNotFound":            404,
	"StatusConflict":            409,
	"StatusUnprocessableEntity": 422,
	"StatusInternalServerError": 500,
	"StatusBadGateway":          502,
	"StatusServiceUnavailable":  503,
	"StatusGone":                410,
	"StatusMethodNotAllowed":    405,
}
