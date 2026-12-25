package models

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/pkg/txerrors"
)

// SignatureMethod is the wallet RPC method that asked for a signature.
type SignatureMethod string

const (
	SignTypedDataV4 SignatureMethod = "eth_signTypedData_v4"
	SignTypedDataV3 SignatureMethod = "eth_signTypedData_v3"
	// SignTypedData is version 4 for objects and the legacy version 1 for
	// arrays, which is how wallets tell the two apart.
	SignTypedData SignatureMethod = "eth_signTypedData"
	SignPersonal  SignatureMethod = "personal_sign"
	SignEth       SignatureMethod = "eth_sign"
)

// SignatureRequest is the wire form of a signing request submitted for
// analysis. All fields are untrusted. The signature itself is never needed
// and never accepted.
type SignatureRequest struct {
	// ChainID is the network the wallet is connected to.
	ChainID uint64 `json:"chainId"`
	// From is the account that would sign.
	From   string          `json:"from"`
	Method SignatureMethod `json:"method"`
	// TypedData is the EIP-712 payload (object, or the JSON string wallets
	// receive) for the eth_signTypedData methods.
	TypedData json.RawMessage `json:"typedData,omitempty"`
	// Message is the text or 0x-hex data for personal_sign and eth_sign.
	Message string `json:"message,omitempty"`
	// Origin is the web origin asking for the signature, e.g.
	// "https://app.example.org". Used only to check sign-in messages.
	Origin string `json:"origin,omitempty"`
}

// SignatureInput is a validated SignatureRequest.
type SignatureInput struct {
	ChainID   uint64
	From      common.Address
	Method    SignatureMethod
	TypedData json.RawMessage
	Message   string
	Origin    string
}

// IsTypedData reports whether the method signs an EIP-712 payload.
func (m SignatureMethod) IsTypedData() bool {
	return m == SignTypedDataV4 || m == SignTypedDataV3 || m == SignTypedData
}

// ParseSignatureRequest validates the envelope of r. The payload itself is
// interpreted later, because a malformed payload is a finding, not an error.
func ParseSignatureRequest(r SignatureRequest, maxBytes int) (*SignatureInput, error) {
	var errs []txerrors.FieldError
	bad := func(field, msg string) { errs = append(errs, txerrors.FieldError{Field: field, Message: msg}) }
	in := &SignatureInput{ChainID: r.ChainID, Method: r.Method, Message: r.Message, Origin: strings.TrimSpace(r.Origin)}
	if r.ChainID == 0 {
		bad("chainId", "is required and must be > 0")
	} else if r.ChainID > MaxChainID {
		bad("chainId", "must not exceed 2^53-1")
	}
	if strings.TrimSpace(r.From) == "" {
		bad("from", "is required")
	} else if a, err := ParseAddress(r.From); err != nil {
		bad("from", err.Error())
	} else {
		in.From = a
	}
	if len(r.Origin) > 2048 {
		bad("origin", "is too long")
	}
	hasTyped := len(r.TypedData) > 0 && string(r.TypedData) != "null"
	switch {
	case r.Method.IsTypedData():
		switch {
		case !hasTyped:
			bad("typedData", "is required for "+string(r.Method))
		case maxBytes > 0 && len(r.TypedData) > maxBytes:
			bad("typedData", "is too large to analyze")
		default:
			in.TypedData = r.TypedData
		}
		if r.Message != "" {
			bad("message", "cannot be combined with "+string(r.Method))
		}
	case r.Method == SignPersonal || r.Method == SignEth:
		if hasTyped {
			bad("typedData", "cannot be combined with "+string(r.Method))
		}
		if maxBytes > 0 && len(r.Message) > maxBytes {
			bad("message", "is too large to analyze")
		}
	case r.Method == "":
		bad("method", "is required")
	default:
		bad("method", "must be eth_signTypedData_v4, eth_signTypedData_v3, eth_signTypedData, personal_sign or eth_sign")
	}
	if len(errs) > 0 {
		return nil, txerrors.Invalid(errs...)
	}
	return in, nil
}

// SignatureKind says what signing a message would do, as far as TxShield can
// tell from its content.
type SignatureKind string

const (
	// SignatureTokenPermission lets a spender move tokens (EIP-2612, DAI,
	// Permit2 allowances, NFT permits).
	SignatureTokenPermission SignatureKind = "token_permission" //nolint:gosec // enum value, not a credential
	// SignatureTokenTransfer lets someone move a fixed amount once
	// (EIP-3009, Permit2 signature transfers).
	SignatureTokenTransfer SignatureKind = "token_transfer" //nolint:gosec // enum value, not a credential
	// SignatureMarketplaceOrder is a Seaport order.
	SignatureMarketplaceOrder SignatureKind = "marketplace_order"
	// SignatureSafeTransaction approves a Safe multisig transaction.
	SignatureSafeTransaction SignatureKind = "safe_transaction"
	// SignatureAccountPermission lets someone act for the signer inside an
	// application, such as a lending app.
	SignatureAccountPermission SignatureKind = "account_permission"
	// SignatureRelayedTransaction is a call that someone else sends to the
	// network, but that counts as made by the signer.
	SignatureRelayedTransaction SignatureKind = "relayed_transaction"
	// SignatureSignIn is an EIP-4361 sign-in message.
	SignatureSignIn SignatureKind = "sign_in"
	// SignatureText is readable text with no on-chain meaning of its own.
	SignatureText SignatureKind = "text"
	// SignatureUnknownTyped is typed data TxShield does not recognize.
	SignatureUnknownTyped SignatureKind = "unknown_typed_data"
	// SignatureOpaque is a hash or binary data: what it stands for cannot
	// be read from the request.
	SignatureOpaque SignatureKind = "opaque_data"
)

// SignatureDomain is the EIP-712 domain. Name and Version are untrusted.
type SignatureDomain struct {
	Name              string   `json:"name,omitempty"`
	Version           string   `json:"version,omitempty"`
	ChainID           Quantity `json:"chainId,omitempty"`
	VerifyingContract string   `json:"verifyingContract,omitempty"`
	Salt              string   `json:"salt,omitempty"`
}

// SignInDetails are the parts of an EIP-4361 sign-in message.
type SignInDetails struct {
	Domain    string `json:"domain"`
	Address   string `json:"address"`
	Statement string `json:"statement,omitempty"`
	URI       string `json:"uri,omitempty"`
	ChainID   string `json:"chainId,omitempty"`
	ExpiresAt string `json:"expirationTime,omitempty"`
}

// SignatureSummary describes a signing request. Text, names, and message
// values come from the requesting site and are untrusted.
type SignatureSummary struct {
	ChainID     uint64          `json:"chainId"`
	ChainName   string          `json:"chainName,omitempty"`
	From        string          `json:"from"`
	Method      SignatureMethod `json:"method"`
	Kind        SignatureKind   `json:"kind"`
	Standard    string          `json:"standard,omitempty"` // e.g. "eip2612", "permit2", "seaport"
	Description string          `json:"description"`
	PrimaryType string          `json:"primaryType,omitempty"`
	// TypeString is the EIP-712 encodeType of the primary type: what the
	// signature really covers.
	TypeString string           `json:"typeString,omitempty"`
	Domain     *SignatureDomain `json:"domain,omitempty"`
	Message    []DecodedParam   `json:"message,omitempty"`
	Text       string           `json:"text,omitempty"`
	SignIn     *SignInDetails   `json:"signIn,omitempty"`
	// ValidUntil is when the signature stops being usable (unix seconds);
	// absent when it has no deadline or none that TxShield recognizes.
	ValidUntil *uint64 `json:"validUntil,omitempty"`
}

// SignedAsset is an asset movement that a signature authorizes.
type SignedAsset struct {
	Asset  AssetRef `json:"asset"`
	Amount Quantity `json:"amount"`
	// From and To are empty when the message does not name them.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
}

// SignatureReport is the analysis of a signing request. Reports are never
// stored.
type SignatureReport struct {
	ID            string           `json:"id"`
	RequestID     string           `json:"requestId,omitempty"`
	EngineVersion string           `json:"engineVersion"`
	AnalyzedAt    time.Time        `json:"analyzedAt"`
	Signature     SignatureSummary `json:"signature"`
	Risk          RiskAssessment   `json:"risk"`
	Verdict       string           `json:"verdict"`
	Findings      []Finding        `json:"findings"`
	// Approvals are the permissions the signature hands out.
	Approvals []ApprovalGrant `json:"approvals"`
	// Outgoing and Incoming are what the signer gives and receives when the
	// signature is used (orders, signed transfers).
	Outgoing []SignedAsset `json:"outgoing"`
	Incoming []SignedAsset `json:"incoming"`
	// Transaction is the analysis of the transaction this signature
	// approves (Safe multisig).
	Transaction     *RiskReport `json:"transaction,omitempty"`
	Recommendations []string    `json:"recommendations"`
	EnabledChecks   []string    `json:"enabledChecks"`
	Warnings        []string    `json:"warnings,omitempty"`
	Disclaimer      string      `json:"disclaimer"`
}

// SignatureDisclaimer is attached to every signature report.
const SignatureDisclaimer = "TxShield reports what its enabled checks could read in this message. " +
	"A signature can be used later, by anyone who holds it, and what a contract does with it cannot be simulated in advance."
