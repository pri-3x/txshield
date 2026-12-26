package models

import (
	"strings"
	"testing"

	"github.com/pri-3x/txshield/pkg/txerrors"
)

func TestParseBatch(t *testing.T) {
	const a, b = "0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222"
	lim := ParseLimits{MaxCalldataBytes: 64}
	parse := func(r TransactionRequest) (*Transaction, error) {
		r.ChainID, r.From = 1, a
		return ParseTransaction(r, lim)
	}
	one, err := parse(TransactionRequest{Calls: []CallRequest{{To: b, Value: "7", Data: "0x01"}}})
	if err != nil || one.IsBatch() || one.To.Hex() != b || one.Value.Int64() != 7 || len(one.Data) != 1 {
		t.Fatalf("a batch of one is a plain call: %+v %v", one, err)
	}
	two, err := parse(TransactionRequest{Calls: []CallRequest{{To: b, Value: "7"}, {To: b, Data: "0x" + strings.Repeat("ab", 33)}}})
	if err != nil || !two.IsBatch() || two.To.Hex() != a || two.Value.Sign() != 0 || len(two.Calls) != 2 {
		t.Fatalf("batch = %+v %v", two, err)
	}
	many := make([]CallRequest, MaxBatchCalls+1)
	for i := range many {
		many[i] = CallRequest{To: b}
	}
	for name, c := range map[string]struct {
		req   TransactionRequest
		field string
	}{
		"with to":        {TransactionRequest{To: b, Calls: []CallRequest{{To: b}}}, "calls"},
		"with data":      {TransactionRequest{Data: "0x01", Calls: []CallRequest{{To: b}}}, "calls"},
		"no target":      {TransactionRequest{Calls: []CallRequest{{To: b}, {Data: "0x01"}}}, "calls[1].to"},
		"bad value":      {TransactionRequest{Calls: []CallRequest{{To: b, Value: "-1"}}}, "calls[0].value"},
		"bad data":       {TransactionRequest{Calls: []CallRequest{{To: b, Data: "zz"}}}, "calls[0].data"},
		"too many":       {TransactionRequest{Calls: many}, "calls"},
		"too much data":  {TransactionRequest{Calls: []CallRequest{{To: b, Data: "0x" + strings.Repeat("ab", 40)}, {To: b, Data: "0x" + strings.Repeat("ab", 40)}}}, "calls"},
		"value overflow": {TransactionRequest{Calls: []CallRequest{{To: b, Value: QuantityFromBig(MaxUint256)}, {To: b, Value: "1"}}}, "calls"},
	} {
		_, err := parse(c.req)
		e, ok := txerrors.As(err)
		if !ok || len(e.Fields) == 0 || e.Fields[0].Field != c.field {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestParseSignatureRequest(t *testing.T) {
	const a = "0x1111111111111111111111111111111111111111"
	for name, c := range map[string]struct {
		req   SignatureRequest
		field string // empty: valid
	}{
		"typed":                {SignatureRequest{ChainID: 1, From: a, Method: SignTypedDataV4, TypedData: []byte(`{}`)}, ""},
		"text":                 {SignatureRequest{ChainID: 1, From: a, Method: SignPersonal, Message: "hi"}, ""},
		"empty text":           {SignatureRequest{ChainID: 1, From: a, Method: SignPersonal}, ""},
		"no chain":             {SignatureRequest{From: a, Method: SignPersonal}, "chainId"},
		"no sender":            {SignatureRequest{ChainID: 1, Method: SignPersonal}, "from"},
		"unknown method":       {SignatureRequest{ChainID: 1, From: a, Method: "eth_sendTransaction"}, "method"},
		"typed without data":   {SignatureRequest{ChainID: 1, From: a, Method: SignTypedDataV4, TypedData: []byte(`null`)}, "typedData"},
		"typed with a message": {SignatureRequest{ChainID: 1, From: a, Method: SignTypedDataV4, TypedData: []byte(`{}`), Message: "hi"}, "message"},
		"text with typed data": {SignatureRequest{ChainID: 1, From: a, Method: SignPersonal, TypedData: []byte(`{}`)}, "typedData"},
		"too large":            {SignatureRequest{ChainID: 1, From: a, Method: SignPersonal, Message: strings.Repeat("x", 101)}, "message"},
		"origin too long":      {SignatureRequest{ChainID: 1, From: a, Method: SignPersonal, Origin: strings.Repeat("x", 3000)}, "origin"},
	} {
		_, err := ParseSignatureRequest(c.req, 100)
		if c.field == "" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if e, ok := txerrors.As(err); !ok || len(e.Fields) == 0 || e.Fields[0].Field != c.field {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestParseAuthorizations(t *testing.T) {
	const a, b = "0x1111111111111111111111111111111111111111", "0x2222222222222222222222222222222222222222"
	parse := func(r TransactionRequest) (*Transaction, error) {
		r.ChainID, r.From = 1, a
		return ParseTransaction(r, ParseLimits{MaxCalldataBytes: 64})
	}
	tx, err := parse(TransactionRequest{To: b, AuthorizationList: []AuthorizationRequest{{ChainID: "10", Address: b}, {Address: a}, {ChainID: "0x1", Address: b}}})
	if err != nil || len(tx.Authorizations) != 3 {
		t.Fatalf("%+v %v", tx, err)
	}
	for i, want := range []bool{false, true, true} {
		if got := tx.Authorizations[i].Applies(1); got != want {
			t.Errorf("authorization %d applies on network 1: %v", i, got)
		}
	}
	if d, ok := tx.Delegate(); !ok || d.Hex() != b {
		t.Errorf("the last one that applies counts: %s %v", d.Hex(), ok)
	}
	if plain, err := parse(TransactionRequest{To: b}); err != nil || plain.Authorizations != nil {
		t.Errorf("%+v %v", plain, err)
	}
	for name, c := range map[string]struct {
		req   TransactionRequest
		field string
	}{
		"bad address":    {TransactionRequest{To: b, AuthorizationList: []AuthorizationRequest{{Address: "0x12"}}}, "authorizationList[0].address"},
		"bad network":    {TransactionRequest{To: b, AuthorizationList: []AuthorizationRequest{{Address: b}, {ChainID: "-1", Address: b}}}, "authorizationList[1].chainId"},
		"too many":       {TransactionRequest{To: b, AuthorizationList: make([]AuthorizationRequest, MaxAuthorizations+1)}, "authorizationList"},
		"with a batch":   {TransactionRequest{Calls: []CallRequest{{To: b}, {To: b}}, AuthorizationList: []AuthorizationRequest{{Address: b}}}, "authorizationList"},
		"for a creation": {TransactionRequest{Data: "0x01", AuthorizationList: []AuthorizationRequest{{Address: b}}}, "authorizationList"},
	} {
		_, err := parse(c.req)
		e, ok := txerrors.As(err)
		if !ok || len(e.Fields) == 0 || e.Fields[0].Field != c.field {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}
