// Package signature reads signing requests (EIP-712 typed data, personal_sign,
// eth_sign) and works out what a signature would authorize.
//
// Everything in a request comes from the site that asked, so parsing is
// strict and never trusts names: a message is recognized by its exact EIP-712
// type string, because that string is part of what is signed and is what the
// verifying contract checks. Values that different wallets could read
// differently are reported instead of guessed.
package signature

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// Limits on untrusted typed data. They are far above real messages.
const (
	maxTypes       = 64
	maxTypeFields  = 512   // over all types
	maxValues      = 16384 // rendered values
	maxDepth       = 48    // nested structs plus array dimensions
	maxProblems    = 20
	maxTypeStrings = 16 << 10
	maxNameLen     = 256 // type and field names
)

var errTooLarge = errors.New("the message is too large to analyze")

const domainType = "EIP712Domain"

type field struct{ Name, Type string }

// typed is parsed EIP-712 data.
type typed struct {
	types      map[string][]field
	primary    string
	typeString string
	domain     models.SignatureDomain
	// message holds the fields of the primary type, rendered like decoded
	// calldata parameters.
	message  []models.DecodedParam
	problems []interfaces.SignatureProblem
}

type parser struct {
	types    map[string][]field
	values   int
	problems []interfaces.SignatureProblem
	err      error // errTooLarge once a limit is hit
}

func (p *parser) problem(path string, misleading bool, format string, args ...any) {
	if len(p.problems) < maxProblems {
		p.problems = append(p.problems, interfaces.SignatureProblem{Path: path, Message: fmt.Sprintf(format, args...), Misleading: misleading})
	}
}

// object decodes a JSON object. Keys are case-sensitive and the last of
// several equal keys wins, exactly like JSON.parse in a wallet.
func object(raw json.RawMessage) (map[string]json.RawMessage, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, false
	}
	return m, true
}

func str(raw json.RawMessage) (string, bool) {
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return "", false
	}
	return *s, true
}

var (
	identifier = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	// Hyperliquid names its types "HyperliquidTransaction:Withdraw". Wallets
	// accept that, and a colon cannot change how the type is encoded.
	typeName   = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$:]*$`)
	arraySplit = regexp.MustCompile(`^(.*)\[([0-9]*)\]$`)
	hexAddress = regexp.MustCompile(`^0x[0-9a-fA-F]{40}$`)
	decimal    = regexp.MustCompile(`^-?[0-9]{1,78}$`)
	hexInteger = regexp.MustCompile(`^0x[0-9a-fA-F]{1,64}$`)
)

// parseTyped reads an EIP-712 payload (or the legacy version 1 array). An
// error other than errTooLarge means the payload has no readable structure.
func parseTyped(raw json.RawMessage) (*typed, error) {
	if s, ok := str(raw); ok { // wallets also receive the object as a JSON string
		raw = json.RawMessage(s)
	}
	if trimmed := strings.TrimSpace(string(raw)); strings.HasPrefix(trimmed, "[") {
		return parseLegacy(raw)
	}
	root, ok := object(raw)
	if !ok {
		return nil, errors.New("it is not a JSON object")
	}
	p := &parser{}
	if err := p.readTypes(root["types"]); err != nil {
		return nil, err
	}
	primary, ok := str(root["primaryType"])
	if !ok || p.types[primary] == nil {
		return nil, errors.New("its primary type is not defined")
	}
	t := &typed{types: p.types, primary: primary}
	var err error
	if t.typeString, err = p.encodeType(primary); err != nil {
		return nil, err
	}
	t.domain = p.readDomain(root["domain"])
	if primary == domainType {
		return nil, errors.New("it only signs a domain, not a message")
	}
	msg, ok := object(root["message"])
	if !ok {
		return nil, errors.New("it has no message")
	}
	t.message = p.structFields("", primary, msg, 0)
	if p.err != nil {
		return nil, p.err
	}
	t.problems = p.problems
	return t, nil
}

// parseLegacy reads eth_signTypedData version 1: a flat list of named,
// typed values without a domain.
func parseLegacy(raw json.RawMessage) (*typed, error) {
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil || len(items) == 0 {
		return nil, errors.New("it is not valid typed data")
	}
	if len(items) > maxTypeFields {
		return nil, errTooLarge
	}
	p := &parser{types: map[string][]field{}}
	t := &typed{types: p.types}
	for i, it := range items {
		m, ok := object(it)
		if !ok {
			return nil, errors.New("it is not valid typed data")
		}
		name, _ := str(m["name"])
		typ, _ := str(m["type"])
		if name == "" {
			name = fmt.Sprintf("value%d", i)
		}
		if !p.validType(typ) {
			return nil, fmt.Errorf("it uses the unknown type %q", clip(typ))
		}
		t.message = append(t.message, models.DecodedParam{Name: name, Type: typ, Value: p.value(name, typ, m["value"], 0)})
	}
	if p.err != nil {
		return nil, p.err
	}
	t.problems = p.problems
	return t, nil
}

func (p *parser) readTypes(raw json.RawMessage) error {
	m, ok := object(raw)
	if !ok {
		return errors.New("it declares no types")
	}
	if len(m) > maxTypes {
		return errTooLarge
	}
	p.types = make(map[string][]field, len(m))
	total := 0
	for name, rawFields := range m {
		var list []json.RawMessage
		if err := json.Unmarshal(rawFields, &list); err != nil {
			return fmt.Errorf("the type %q is not a list of fields", clip(name))
		}
		if len(name) > maxNameLen || !typeName.MatchString(name) || isAtomic(name) {
			return fmt.Errorf("it declares a type with the invalid name %q", clip(name))
		}
		if total += len(list); total > maxTypeFields {
			return errTooLarge
		}
		fields := make([]field, 0, len(list))
		seen := map[string]bool{}
		for _, rf := range list {
			fm, ok := object(rf)
			if !ok {
				return fmt.Errorf("the type %q is not a list of fields", clip(name))
			}
			fn, _ := str(fm["name"])
			ft, _ := str(fm["type"])
			if len(fn) > maxNameLen || !identifier.MatchString(fn) {
				return fmt.Errorf("the type %q has a field with the invalid name %q", clip(name), clip(fn))
			}
			if seen[fn] {
				return fmt.Errorf("the type %q declares %q twice", clip(name), clip(fn))
			}
			seen[fn] = true
			fields = append(fields, field{Name: fn, Type: ft})
		}
		p.types[name] = fields
	}
	for name, fields := range p.types {
		for _, f := range fields {
			if !p.validType(f.Type) {
				return fmt.Errorf("the field %q of %q has the unknown type %q", clip(f.Name), clip(name), clip(f.Type))
			}
		}
	}
	return nil
}

// baseType strips array suffixes and returns how many there were.
func baseType(t string) (string, int) {
	n := 0
	for {
		m := arraySplit.FindStringSubmatch(t)
		if m == nil {
			return t, n
		}
		t = m[1]
		n++
	}
}

func (p *parser) validType(t string) bool {
	if len(t) > maxNameLen {
		return false
	}
	base, dims := baseType(t)
	return dims <= maxDepth && (isAtomic(base) || p.types[base] != nil)
}

func isAtomic(t string) bool {
	switch t {
	case "address", "bool", "string", "bytes":
		return true
	}
	if _, _, ok := intType(t); ok {
		return true
	}
	_, ok := fixedBytes(t)
	return ok
}

func intType(t string) (bits int, signed, ok bool) {
	rest, isUint := strings.CutPrefix(t, "uint")
	if !isUint {
		var isInt bool
		if rest, isInt = strings.CutPrefix(t, "int"); !isInt {
			return 0, false, false
		}
		signed = true
	}
	if rest == "" { // alias some libraries accept
		return 256, signed, true
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 8 || n > 256 || n%8 != 0 || strconv.Itoa(n) != rest {
		return 0, false, false
	}
	return n, signed, true
}

func fixedBytes(t string) (int, bool) {
	rest, ok := strings.CutPrefix(t, "bytes")
	if !ok || rest == "" {
		return 0, false
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 1 || n > 32 || strconv.Itoa(n) != rest {
		return 0, false
	}
	return n, true
}

// encodeType builds the EIP-712 type string: the type itself, then every
// struct it uses, sorted by name.
func (p *parser) encodeType(primary string) (string, error) {
	deps := map[string]bool{}
	var visit func(name string)
	visit = func(name string) {
		if deps[name] {
			return
		}
		deps[name] = true
		for _, f := range p.types[name] {
			if base, _ := baseType(f.Type); p.types[base] != nil {
				visit(base)
			}
		}
	}
	visit(primary)
	delete(deps, primary)
	names := make([]string, 0, len(deps))
	for d := range deps {
		names = append(names, d)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range append([]string{primary}, names...) {
		b.WriteString(name)
		b.WriteByte('(')
		for i, f := range p.types[name] {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(f.Type + " " + f.Name)
		}
		b.WriteByte(')')
		if b.Len() > maxTypeStrings {
			return "", errTooLarge
		}
	}
	return b.String(), nil
}

var domainFields = []field{{"name", "string"}, {"version", "string"}, {"chainId", "uint256"}, {"verifyingContract", "address"}, {"salt", "bytes32"}}

func (p *parser) readDomain(raw json.RawMessage) models.SignatureDomain {
	m, ok := object(raw)
	if !ok {
		if len(raw) > 0 && string(raw) != "null" {
			p.problem("domain", true, "is not an object")
		}
		m = map[string]json.RawMessage{}
	}
	declared := p.types[domainType]
	if declared == nil { // libraries add it from the fields that are present
		for _, f := range domainFields {
			if _, ok := m[f.Name]; ok {
				declared = append(declared, f)
			}
		}
		p.types[domainType] = declared
	}
	var d models.SignatureDomain
	for _, prm := range p.structFields("domain", domainType, m, 0) {
		v, _ := prm.Value.(string)
		switch prm.Name {
		case "name":
			d.Name = v
		case "version":
			d.Version = v
		case "chainId":
			if _, err := models.ParseUint256(v); err == nil {
				d.ChainID = models.Quantity(v)
			}
		case "verifyingContract":
			if hexAddress.MatchString(v) {
				d.VerifyingContract = v
			}
		case "salt":
			d.Salt = v
		}
	}
	return d
}

// knownExtra lists values that honest applications send along without
// declaring them: OpenSea with every listing, and the version of a domain,
// which wallets do not show.
var knownExtra = map[string]bool{
	"OrderComponents.totalOriginalConsiderationItems": true,
	domainType + ".version":                           true,
}

// structFields renders the declared fields of a struct value in order.
func (p *parser) structFields(path, typ string, m map[string]json.RawMessage, depth int) []models.DecodedParam {
	fields := p.types[typ]
	out := make([]models.DecodedParam, 0, len(fields))
	for _, f := range fields {
		at := f.Name
		if path != "" {
			at = path + "." + f.Name
		}
		out = append(out, models.DecodedParam{Name: f.Name, Type: f.Type, Value: p.value(at, f.Type, m[f.Name], depth+1)})
		delete(m, f.Name)
	}
	extra := make([]string, 0, len(m)) // what is left was not declared
	for k := range m {
		if !knownExtra[typ+"."+k] {
			extra = append(extra, clip(k))
		}
	}
	if len(extra) > 0 {
		sort.Strings(extra)
		if len(extra) > 5 {
			extra = append(extra[:5], "…")
		}
		where := path
		if where == "" {
			where = "message"
		}
		p.problem(where, false, "contains values that the signature does not cover: %s", strings.Join(extra, ", "))
	}
	return out
}

// value renders one value, reporting anything a wallet could read
// differently.
func (p *parser) value(path, typ string, raw json.RawMessage, depth int) any {
	if p.values++; p.values > maxValues || depth > maxDepth {
		p.err = errTooLarge
	}
	if p.err != nil {
		return nil
	}
	null := len(raw) == 0 || string(raw) == "null"
	if null {
		p.problem(path, false, "is declared but has no value")
	}
	if m := arraySplit.FindStringSubmatch(typ); m != nil {
		var items []json.RawMessage
		if null || json.Unmarshal(raw, &items) != nil {
			if !null {
				p.problem(path, true, "should be a list")
			}
			return []any{}
		}
		if m[2] != "" && m[2] != strconv.Itoa(len(items)) {
			p.problem(path, true, "should have %s entries but has %d", m[2], len(items))
		}
		out := make([]any, 0, min(len(items), maxValues))
		for i, it := range items {
			if p.err != nil {
				break
			}
			out = append(out, p.value(fmt.Sprintf("%s[%d]", path, i), m[1], it, depth+1))
		}
		return out
	}
	if p.types[typ] != nil {
		m, ok := object(raw)
		if !ok {
			if !null {
				p.problem(path, true, "should be a %s", clip(typ))
			}
			return []models.DecodedParam{}
		}
		return p.structFields(path, typ, m, depth)
	}
	if null {
		return ""
	}
	return p.atom(path, typ, raw)
}

func (p *parser) atom(path, typ string, raw json.RawMessage) any {
	s, isString := str(raw)
	text := clip(strings.TrimSpace(string(raw)))
	switch typ {
	case "address":
		if isString && hexAddress.MatchString(s) {
			return common.HexToAddress(s).Hex()
		}
		p.problem(path, true, "should be an address but is %s", text)
		return text
	case "bool":
		var b bool
		if json.Unmarshal(raw, &b) == nil {
			return b
		}
		// Wallets take any non-empty value as true, so "false" signs true.
		p.problem(path, true, "should be true or false but is %s, which wallets treat as true or false depending on the software", text)
		return text != "0" && text != `""`
	case "string":
		if !isString {
			p.problem(path, false, "should be text but is %s", text)
			return text
		}
		return s
	case "bytes":
		if isString {
			if _, err := hexutil.Decode(s); err == nil {
				return strings.ToLower(s)
			}
			if s == "" || s == "0x" {
				return "0x"
			}
			p.problem(path, false, "should be 0x-prefixed data but is text")
			return hexutil.Encode([]byte(s))
		}
		p.problem(path, true, "should be 0x-prefixed data but is %s", text)
		return text
	}
	if n, ok := fixedBytes(typ); ok {
		if isString {
			if b, err := hexutil.Decode(s); err == nil {
				if len(b) != n {
					p.problem(path, len(b) > n, "should be %d bytes long but is %d", n, len(b))
				}
				return strings.ToLower(s)
			}
		}
		p.problem(path, true, "should be %d bytes of 0x-prefixed data but is %s", n, text)
		return text
	}
	bits, signed, _ := intType(typ)
	return p.integer(path, raw, s, isString, text, bits, signed)
}

var maxSafeInteger = big.NewInt(1<<53 - 1)

func (p *parser) integer(path string, raw json.RawMessage, s string, isString bool, text string, bits int, signed bool) any {
	v := new(big.Int)
	switch {
	case isString && decimal.MatchString(s):
		v.SetString(s, 10)
	case isString && hexInteger.MatchString(s):
		v.SetString(s[2:], 16)
	case !isString && decimal.Match(raw):
		v.SetString(string(raw), 10)
		if new(big.Int).Abs(v).Cmp(maxSafeInteger) > 0 {
			p.problem(path, true, "is written as a plain number too large to be exact, so wallets round it")
		}
	default:
		p.problem(path, true, "should be a whole number but is %s", text)
		return text
	}
	lo, hi := new(big.Int), new(big.Int).Lsh(big.NewInt(1), uint(bits)) //nolint:gosec // bits is 8..256
	if signed {
		hi.Rsh(hi, 1)
		lo.Neg(hi)
	}
	if v.Cmp(lo) < 0 || v.Cmp(hi) >= 0 {
		p.problem(path, true, "is out of range for its type")
	}
	return v.String()
}

// clip shortens untrusted text quoted in messages.
func clip(s string) string {
	r := []rune(s)
	if len(r) > 60 {
		return string(r[:60]) + "…"
	}
	return s
}
