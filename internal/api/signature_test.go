package api

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/pri-3x/txshield/pkg/models"
)

func permitRequest(chainID int) map[string]any {
	typed := fmt.Sprintf(`{"types":{"EIP712Domain":[{"name":"chainId","type":"uint256"},{"name":"verifyingContract","type":"address"}],
		"Permit":[{"name":"owner","type":"address"},{"name":"spender","type":"address"},{"name":"value","type":"uint256"},{"name":"nonce","type":"uint256"},{"name":"deadline","type":"uint256"}]},
		"primaryType":"Permit","domain":{"chainId":%d,"verifyingContract":"%s"},
		"message":{"owner":"%s","spender":"0x2222222222222222222222222222222222222222","value":"0x%s","nonce":0,"deadline":"99999999999"}}`, chainID, usdc, sender, strings.Repeat("f", 64))
	return map[string]any{"chainId": 1, "from": sender, "method": "eth_signTypedData_v4", "typedData": typed}
}

func TestSignatureEndpoint(t *testing.T) {
	store := &memStore{}
	s := engineServer(t, store, nil)
	rr := post(t, s, "/api/v1/signatures/analyze", permitRequest(1))
	if rr.Code != 200 {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	var r models.SignatureReport
	if err := json.Unmarshal(rr.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Signature.Kind != models.SignatureTokenPermission || len(r.Approvals) != 1 || !r.Approvals[0].Unlimited || r.Risk.Score < 20 || r.RequestID == "" {
		t.Fatalf("report = %s", rr.Body)
	}
	if len(store.reports) != 0 {
		t.Fatal("signing requests must never be stored")
	}
}

func TestSignatureEndpointRejectsBadInput(t *testing.T) {
	s := engineServer(t, nil, nil)
	for name, c := range map[string]struct {
		body any
		code int
	}{
		"empty":         {map[string]any{}, 400},
		"unknown field": {map[string]any{"chainId": 1, "from": sender, "method": "personal_sign", "signature": "0x00"}, 400},
		"other method":  {map[string]any{"chainId": 1, "from": sender, "method": "eth_sendTransaction"}, 400},
		"too many types": {map[string]any{"chainId": 1, "from": sender, "method": "eth_signTypedData_v4", "typedData": map[string]any{
			"primaryType": "T0", "message": map[string]any{}, "types": func() map[string]any {
				m := map[string]any{}
				for i := range 100 {
					m[fmt.Sprintf("T%d", i)] = []any{}
				}
				return m
			}()}}, 413},
	} {
		if rr := post(t, s, "/api/v1/signatures/analyze", c.body); rr.Code != c.code {
			t.Errorf("%s: %d %s", name, rr.Code, rr.Body)
		}
	}
	// A payload no wallet can parse is a result, not an error.
	rr := post(t, s, "/api/v1/signatures/analyze", map[string]any{"chainId": 1, "from": sender, "method": "eth_signTypedData_v4", "typedData": "nonsense"})
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), "TXS-SIGN-005") {
		t.Errorf("unreadable payload: %d %s", rr.Code, rr.Body)
	}
}

func TestInstallTokenMayAnalyzeSignatures(t *testing.T) {
	s := installServer(t, &memStore{}, nil)
	_, tok := issueToken(t, s, "203.0.113.9")
	body := map[string]any{"chainId": 1, "from": sender, "method": "personal_sign", "message": "0x48656c6c6f"}
	if rr := authed(t, s, "POST", "/api/v1/signatures/analyze", tok, body); rr.Code != 200 || !strings.Contains(rr.Body.String(), `"text":"Hello"`) {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
}

func TestAnalyzeBatchEndpoint(t *testing.T) {
	s := engineServer(t, nil, nil)
	body := map[string]any{"chainId": 1, "from": sender, "calls": []any{
		map[string]any{"to": usdc, "data": approveMax}, map[string]any{"to": "0x2222222222222222222222222222222222222222", "value": "1"}}}
	rr := post(t, s, "/api/v1/analyze", body)
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"batchSize":2`) || !strings.Contains(rr.Body.String(), "TXS-APPROVAL-001") {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
	body["to"] = usdc
	if rr := post(t, s, "/api/v1/analyze", body); rr.Code != 400 || errBody(t, rr).Fields[0].Field != "calls" {
		t.Fatalf("%d %s", rr.Code, rr.Body)
	}
}
