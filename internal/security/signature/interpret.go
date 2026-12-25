package signature

import (
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/pri-3x/txshield/internal/logging"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
	"github.com/pri-3x/txshield/pkg/txerrors"
)

// Exact EIP-712 type strings. The verifying contract recomputes the hash of
// this string, so a message with any other type cannot be used as one of
// these, and one with exactly this type always can.
const (
	typeEIP2612      = "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
	typeDAI          = "Permit(address holder,address spender,uint256 nonce,uint256 expiry,bool allowed)"
	typeNFTPermit    = "Permit(address spender,uint256 tokenId,uint256 nonce,uint256 deadline)"
	typePermitForAll = "PermitForAll(address operator,bool approved,uint256 nonce,uint256 deadline)"

	permitDetails     = "PermitDetails(address token,uint160 amount,uint48 expiration,uint48 nonce)"
	typePermit2Single = "PermitSingle(PermitDetails details,address spender,uint256 sigDeadline)" + permitDetails
	typePermit2Batch  = "PermitBatch(PermitDetails[] details,address spender,uint256 sigDeadline)" + permitDetails

	tokenPermissions      = "TokenPermissions(address token,uint256 amount)"
	typeTransferFrom      = "PermitTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline)" + tokenPermissions
	typeBatchTransferFrom = "PermitBatchTransferFrom(TokenPermissions[] permitted,address spender,uint256 nonce,uint256 deadline)" + tokenPermissions
	// Witness variants end with one application-defined struct.
	prefixWitness      = "PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,"
	prefixBatchWitness = "PermitBatchWitnessTransferFrom(TokenPermissions[] permitted,address spender,uint256 nonce,uint256 deadline,"

	authorizationFields = "(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"
	typeTransferAuth    = "TransferWithAuthorization" + authorizationFields
	typeReceiveAuth     = "ReceiveWithAuthorization" + authorizationFields

	considerationItem = "ConsiderationItem(uint8 itemType,address token,uint256 identifierOrCriteria,uint256 startAmount,uint256 endAmount,address recipient)"
	offerItem         = "OfferItem(uint8 itemType,address token,uint256 identifierOrCriteria,uint256 startAmount,uint256 endAmount)"
	orderComponents   = "OrderComponents(address offerer,address zone,OfferItem[] offer,ConsiderationItem[] consideration,uint8 orderType,uint256 startTime,uint256 endTime,bytes32 zoneHash,uint256 salt,bytes32 conduitKey,uint256 counter)"
	typeSeaport       = orderComponents + considerationItem + offerItem
	suffixBulk        = " tree)" + considerationItem + offerItem + orderComponents

	// CoW Swap (GPv2Order.sol)
	typeCoW = "Order(address sellToken,address buyToken,address receiver,uint256 sellAmount,uint256 buyAmount,uint32 validTo,bytes32 appData,uint256 feeAmount,string kind,bool partiallyFillable,string sellTokenBalance,string buyTokenBalance)"

	typeSafeTx = "SafeTx(address to,uint256 value,bytes data,uint8 operation,uint256 safeTxGas,uint256 baseGas,uint256 gasPrice,address gasToken,address refundReceiver,uint256 nonce)"
)

var bulkOrder = regexp.MustCompile(`^BulkOrder\(OrderComponents(\[2\])+$`)

var (
	// cowSettlement settles CoW Swap orders; it has this address on every network.
	cowSettlement = common.HexToAddress("0x9008D19f58AAbD9eD0D60971565AA8510560ab41")
	// nativeMarker stands for the native currency in CoW Swap orders.
	nativeMarker = common.HexToAddress("0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE")
)

// maxOrders bounds how many orders of a bulk signature are read.
const maxOrders = 64

// Interpretation is what a signing request means, as far as its content can
// be read.
type Interpretation struct {
	// ChainID is the network the signature is valid on: the domain's when it
	// names one, otherwise the wallet's.
	ChainID   uint64
	From      common.Address
	Facts     interfaces.SignatureFacts
	Approvals []models.ApprovalGrant
	// VerifyingContract is the contract that would check the signature.
	VerifyingContract *common.Address
	// Decoded carries the message fields for the shared rules.
	Decoded  *models.DecodedCall
	SafeTx   *SafeTransaction
	Warnings []string
}

// SafeTransaction is the transaction a Safe owner approves by signing.
type SafeTransaction struct {
	Safe      common.Address
	To        common.Address
	Value     *big.Int
	Data      []byte
	Operation uint8
	// RefundsGas is set when the Safe also pays the executor.
	RefundsGas bool
	Call       *models.DecodedCall
}

type reader struct {
	in  *models.SignatureInput
	out *Interpretation
	sum *models.SignatureSummary
	msg []models.DecodedParam
	// contract is the domain's verifying contract, "" when absent.
	contract string
}

// Interpret reads a signing request. It fails only when the request is too
// large to read; unreadable or misleading content is reported in the facts.
func Interpret(in *models.SignatureInput) (*Interpretation, error) {
	out := &Interpretation{ChainID: in.ChainID, From: in.From}
	out.Facts.Summary = models.SignatureSummary{ChainID: in.ChainID, From: in.From.Hex(), Method: in.Method}
	out.Facts.WalletChainID = in.ChainID
	out.Facts.OriginHost = hostOf(in.Origin)
	r := &reader{in: in, out: out, sum: &out.Facts.Summary}
	var err error
	if in.Method.IsTypedData() {
		err = r.typedData()
	} else {
		r.message()
	}
	if err != nil {
		return nil, err
	}
	for i := range out.Approvals {
		out.Approvals[i].OwnerIsSender = common.HexToAddress(out.Approvals[i].Owner) == in.From
		out.Approvals[i].Signed = true
	}
	return out, nil
}

func hostOf(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

func (r *reader) warn(format string, args ...any) {
	r.out.Warnings = append(r.out.Warnings, fmt.Sprintf(format, args...))
}

func (r *reader) opaque(kind models.SignatureKind, why, description string) {
	r.sum.Kind, r.sum.Description, r.out.Facts.Opaque = kind, description, why
}

// ---------------------------------------------------------------------------
// Typed data

func (r *reader) typedData() error {
	t, err := parseTyped(r.in.TypedData)
	if errors.Is(err, errTooLarge) {
		return txerrors.New(txerrors.KindPayloadTooLarge, "message_too_large", "the message is too large to analyze")
	}
	if err != nil {
		r.opaque(models.SignatureOpaque, "the typed data could not be read: "+err.Error(), "Sign typed data that could not be read")
		r.out.Facts.Problems = []interfaces.SignatureProblem{{Path: "typedData", Message: "cannot be read: " + err.Error(), Misleading: true}}
		return nil
	}
	r.msg = t.message
	r.contract = t.domain.VerifyingContract
	r.out.Facts.Problems = t.problems
	r.sum.PrimaryType, r.sum.TypeString, r.sum.Message = t.primary, t.typeString, t.message
	if t.domain != (models.SignatureDomain{}) {
		d := t.domain
		r.sum.Domain = &d
	}
	if id, ok := new(big.Int).SetString(string(t.domain.ChainID), 10); ok && id.IsUint64() && id.Uint64() > 0 && id.Uint64() <= models.MaxChainID {
		r.out.ChainID = id.Uint64()
		r.sum.ChainID = id.Uint64()
	}
	if r.contract != "" {
		a := common.HexToAddress(r.contract)
		r.out.VerifyingContract = &a
	}
	r.out.Decoded = &models.DecodedCall{Kind: models.CallContract, CallType: models.CallTypeCall, Target: r.contract, Method: t.primary, Params: t.message, Source: models.DecodeNone}
	r.classify(t)
	return nil
}

func (r *reader) classify(t *typed) {
	ts := t.typeString
	switch {
	case ts == typeEIP2612:
		r.permission("eip2612", "deadline")
		r.grant(withAmount(models.ApprovalGrant{Kind: models.ApprovalEIP2612, Token: r.contract, Owner: r.addr("owner"), Spender: r.addr("spender"),
			Expiration: u64(r.big("deadline"))}, r.msg, "value", core.MaxUint256))
	case ts == typeDAI:
		r.permission("dai-permit", "expiry")
		allowed := r.bool("allowed")
		g := models.ApprovalGrant{Kind: models.ApprovalDAIPermit, Token: r.contract, Owner: r.addr("holder"), Spender: r.addr("spender"), Unlimited: allowed, Revocation: !allowed}
		if allowed {
			g.Amount = models.QuantityFromBig(core.MaxUint256)
		}
		if e := r.big("expiry"); e.Sign() != 0 { // 0 never expires
			g.Expiration = u64(e)
		}
		r.grant(g)
	case ts == typeNFTPermit:
		r.permission("eip4494", "deadline")
		r.grant(models.ApprovalGrant{Kind: models.ApprovalNFTPermit, Token: r.contract, Owner: r.in.From.Hex(), Spender: r.addr("spender"),
			TokenID: models.QuantityFromBig(r.big("tokenId")), Expiration: u64(r.big("deadline"))})
	case ts == typePermitForAll:
		r.permission("permit-for-all", "deadline")
		approved := r.bool("approved")
		r.grant(models.ApprovalGrant{Kind: models.ApprovalOperatorPermit, Token: r.contract, Owner: r.in.From.Hex(), Spender: r.addr("operator"),
			Approved: &approved, Unlimited: approved, Revocation: !approved, Expiration: u64(r.big("deadline"))})
	case ts == typePermit2Single || ts == typePermit2Batch:
		r.permission("permit2", "sigDeadline")
		for _, d := range r.list("details") {
			r.grant(withAmount(models.ApprovalGrant{Kind: models.ApprovalPermit2Signed, Token: addrOf(d, "token"), Owner: r.in.From.Hex(), Spender: r.addr("spender"),
				Expiration: u64(bigOf(d, "expiration"))}, d, "amount", core.MaxUint160))
		}
	case ts == typeTransferFrom || ts == typeBatchTransferFrom || (strings.HasPrefix(ts, prefixWitness) || strings.HasPrefix(ts, prefixBatchWitness)) && strings.Contains(ts, ")"+tokenPermissions):
		r.permit2Transfer(t)
	case ts == typeTransferAuth || ts == typeReceiveAuth:
		r.authorization()
	case ts == typeSeaport || isBulk(ts):
		r.orders()
	case ts == typeCoW && common.HexToAddress(r.contract) == cowSettlement:
		r.cowOrder()
	case ts == typeSafeTx:
		r.safe()
	default:
		r.unknown(t)
	}
}

func isBulk(ts string) bool {
	head, ok := strings.CutSuffix(ts, suffixBulk)
	return ok && bulkOrder.MatchString(head)
}

// permission fills the summary of a permit-style message.
func (r *reader) permission(standard, deadline string) {
	r.sum.Kind, r.sum.Standard = models.SignatureTokenPermission, standard
	r.validUntil(r.big(deadline), standard == "dai-permit")
	if r.contract == "" {
		r.warn("the message names no contract, so TxShield cannot tell which token it is for")
	}
}

func (r *reader) validUntil(v *big.Int, zeroIsNever bool) {
	if zeroIsNever && v.Sign() == 0 {
		return
	}
	// Later than the year 9999 means "no deadline".
	if v.IsUint64() && v.Uint64() <= 253402300799 {
		x := v.Uint64()
		r.sum.ValidUntil = &x
	}
}

func (r *reader) grant(g models.ApprovalGrant) {
	g.Contract = r.contract
	g.Via = "signature"
	r.out.Approvals = append(r.out.Approvals, g)
	switch n := len(r.out.Approvals); {
	case n > 1:
		r.sum.Description = fmt.Sprintf("Let %s use %d different tokens of %s", g.Spender, n, g.Owner)
	case g.Revocation:
		r.sum.Description = fmt.Sprintf("Remove the permission of %s for token %s", g.Spender, g.Token)
	default:
		r.sum.Description = fmt.Sprintf("Let %s use %s of %s", g.Spender, amountOf(g), g.Owner)
	}
	if common.HexToAddress(g.Owner) != r.in.From && len(r.out.Approvals) == 1 {
		r.warn("the message is about the tokens of %s, not of the signing account", g.Owner)
	}
}

func amountOf(g models.ApprovalGrant) string {
	switch {
	case g.Approved != nil:
		return "every token of collection " + g.Token
	case g.TokenID != "":
		return fmt.Sprintf("token #%s of %s", g.TokenID, g.Token)
	case g.Unlimited:
		return "an unlimited amount of token " + g.Token
	case g.Amount == "":
		return "an unreadable amount of token " + g.Token
	default:
		return fmt.Sprintf("up to %s base units of token %s", g.Amount, g.Token)
	}
}

func (r *reader) permit2Transfer(t *typed) {
	r.sum.Kind, r.sum.Standard = models.SignatureTokenTransfer, "permit2"
	r.validUntil(r.big("deadline"), false)
	r.out.Facts.Conditional = strings.Contains(t.primary, "Witness")
	for _, d := range r.list("permitted") {
		r.grant(withAmount(models.ApprovalGrant{Kind: models.ApprovalPermit2Transfer, Token: addrOf(d, "token"), Owner: r.in.From.Hex(), Spender: r.addr("spender"),
			Expiration: u64(r.big("deadline"))}, d, "amount", core.MaxUint256))
	}
}

func (r *reader) authorization() {
	r.sum.Kind, r.sum.Standard = models.SignatureTokenTransfer, "eip3009"
	r.validUntil(r.big("validBefore"), false)
	from, to, amt := r.addr("from"), r.addr("to"), models.QuantityFromBig(r.big("value"))
	r.sum.Description = fmt.Sprintf("Send %s base units of token %s to %s", amt, r.contract, to)
	if common.HexToAddress(from) != r.in.From {
		r.warn("the message moves tokens of %s, not of the signing account", from)
		return
	}
	r.out.Facts.Outgoing = []models.SignedAsset{{Asset: models.AssetRef{Kind: models.AssetERC20, Address: r.contract}, Amount: amt, From: from, To: to}}
}

// orders reads one Seaport order or a tree of them.
func (r *reader) orders() {
	r.sum.Kind, r.sum.Standard = models.SignatureMarketplaceOrder, "seaport"
	var found [][]models.DecodedParam
	if v, ok := param(r.msg, "tree"); ok {
		collectStructs(v, &found)
	} else {
		found = [][]models.DecodedParam{r.msg}
	}
	if len(found) > maxOrders {
		r.warn("the message contains %d orders; only the first %d were read", len(found), maxOrders)
		found = found[:maxOrders]
	}
	f := &r.out.Facts
	for _, c := range found {
		o := interfaces.SignedOrder{Offerer: addrOf(c, "offerer")}
		if common.HexToAddress(o.Offerer) == (common.Address{}) {
			continue // bulk orders pad the tree with empty orders
		}
		offer, _ := param(c, "offer")
		for _, it := range structs(offer) {
			o.Outgoing = append(o.Outgoing, item(it, true, o.Offerer, ""))
		}
		cons, _ := param(c, "consideration")
		for _, it := range structs(cons) {
			if addrOf(it, "recipient") == o.Offerer {
				o.Incoming = append(o.Incoming, item(it, false, "", o.Offerer))
			}
		}
		f.Orders = append(f.Orders, o)
		f.Outgoing = append(f.Outgoing, o.Outgoing...)
		f.Incoming = append(f.Incoming, o.Incoming...)
		if common.HexToAddress(o.Offerer) != r.in.From {
			r.warn("the order is made by %s, not by the signing account", o.Offerer)
		}
		if len(found) == 1 {
			r.validUntil(bigOf(c, "endTime"), false)
		}
	}
	switch len(f.Orders) {
	case 1:
		r.sum.Description = fmt.Sprintf("Offer %d item(s) in exchange for %d item(s) on Seaport", len(f.Outgoing), len(f.Incoming))
	default:
		r.sum.Description = fmt.Sprintf("Place %d orders on Seaport, offering %d item(s) in exchange for %d", len(f.Orders), len(f.Outgoing), len(f.Incoming))
	}
}

// cowOrder reads a CoW Swap order: sell at most this much for at least that.
func (r *reader) cowOrder() {
	r.sum.Kind, r.sum.Standard = models.SignatureMarketplaceOrder, "cowswap"
	r.validUntil(r.big("validTo"), false)
	signer := r.in.From.Hex()
	receiver := common.HexToAddress(r.addr("receiver"))
	if receiver == (common.Address{}) { // means the signer
		receiver = r.in.From
	}
	sold := new(big.Int).Add(r.big("sellAmount"), r.big("feeAmount"))
	o := interfaces.SignedOrder{Offerer: signer, Outgoing: []models.SignedAsset{{
		Asset: models.AssetRef{Kind: models.AssetERC20, Address: r.addr("sellToken")}, Amount: models.QuantityFromBig(sold), From: signer,
	}}}
	r.sum.Description = "Sell tokens on CoW Swap"
	if receiver == r.in.From {
		bought := models.AssetRef{Kind: models.AssetERC20, Address: r.addr("buyToken")}
		if common.HexToAddress(bought.Address) == nativeMarker {
			bought = models.AssetRef{Kind: models.AssetNative}
		}
		o.Incoming = []models.SignedAsset{{Asset: bought, Amount: models.QuantityFromBig(r.big("buyAmount")), To: signer}}
	} else {
		r.sum.Description += "; the proceeds go to " + receiver.Hex()
	}
	f := &r.out.Facts
	f.Orders, f.Outgoing, f.Incoming = []interfaces.SignedOrder{o}, o.Outgoing, o.Incoming
}

// item converts an order item. Auction amounts move between a start and an
// end value; the report shows the one that is worse for the signer.
func item(it []models.DecodedParam, outgoing bool, from, to string) models.SignedAsset {
	a, b := bigOf(it, "startAmount"), bigOf(it, "endAmount")
	if (a.Cmp(b) < 0) == outgoing {
		a = b
	}
	ref := models.AssetRef{Address: addrOf(it, "token")}
	switch bigOf(it, "itemType").Int64() {
	case 0:
		ref = models.AssetRef{Kind: models.AssetNative}
	case 1:
		ref.Kind = models.AssetERC20
	case 2:
		ref.Kind, ref.TokenID = models.AssetERC721, models.QuantityFromBig(bigOf(it, "identifierOrCriteria"))
	case 3:
		ref.Kind, ref.TokenID = models.AssetERC1155, models.QuantityFromBig(bigOf(it, "identifierOrCriteria"))
	case 4: // any token that matches the criteria
		ref.Kind = models.AssetERC721
	default:
		ref.Kind = models.AssetERC1155
	}
	return models.SignedAsset{Asset: ref, Amount: models.QuantityFromBig(a), From: from, To: to}
}

func (r *reader) safe() {
	r.sum.Kind, r.sum.Standard = models.SignatureSafeTransaction, "safe"
	r.sum.Description = "Approve a transaction from the Safe " + r.contract
	if r.contract == "" {
		r.opaque(models.SignatureSafeTransaction, "it does not say which Safe it is for", "Approve a transaction from an unnamed Safe")
		return
	}
	v, _ := param(r.msg, "data")
	s, _ := v.(string)
	data, err := hexutil.Decode(s)
	if err != nil && s != "0x" && s != "" {
		return // reported as a problem by the parser
	}
	op := r.big("operation")
	if !op.IsUint64() || op.Uint64() > 1 {
		r.out.Facts.Problems = append(r.out.Facts.Problems, interfaces.SignatureProblem{Path: "operation", Message: "is not a valid Safe operation", Misleading: true})
		return
	}
	r.out.SafeTx = &SafeTransaction{
		Safe: common.HexToAddress(r.contract), To: common.HexToAddress(r.addr("to")), Value: r.big("value"), Data: data,
		Operation: uint8(op.Uint64()), RefundsGas: r.big("gasPrice").Sign() > 0, //nolint:gosec // 0 or 1, checked above
	}
}

var assetWords = regexp.MustCompile(`(?i)permit|approv|allowance|spender|operator|delegat|transfer|withdraw|order|listing|bid|offer|swap|sell|borrow|claim`)

func (r *reader) unknown(t *typed) {
	r.sum.Kind = models.SignatureUnknownTyped
	name := t.primary
	if name == "" {
		name = "unnamed"
	}
	r.sum.Description = fmt.Sprintf("Sign a message of type %s that TxShield does not recognize", logging.Sanitize(name, 60))
	if onlyHashes(t.message) {
		r.out.Facts.Opaque = "its only content is a hash"
	}
	r.warn("TxShield does not know this message type, so it cannot say what the signature would allow")
	seen := map[string]bool{}
	add := func(name string) {
		if name != "" && !seen[name] && assetWords.MatchString(name) && len(r.out.Facts.Hints) < 6 {
			seen[name] = true
			r.out.Facts.Hints = append(r.out.Facts.Hints, logging.Sanitize(name, 60))
		}
	}
	add(t.primary)
	var walk func(ps []models.DecodedParam)
	walk = func(ps []models.DecodedParam) {
		for _, p := range ps {
			add(p.Name)
			for _, s := range structs(p.Value) {
				walk(s)
			}
		}
	}
	walk(t.message)
}

func onlyHashes(ps []models.DecodedParam) bool {
	for _, p := range ps {
		if p.Type != "bytes32" && p.Type != "bytes" {
			return false
		}
	}
	return len(ps) > 0
}

// ---------------------------------------------------------------------------
// Plain messages

const maxText = 16 << 10

var bareHash = regexp.MustCompile(`^\s*(0x)?[0-9a-fA-F]{64}\s*$`)

func (r *reader) message() {
	data := []byte(r.in.Message)
	if strings.HasPrefix(r.in.Message, "0x") {
		if b, err := hexutil.Decode(r.in.Message); err == nil {
			data = b
		}
	}
	text := string(data)
	hash := len(data) == 32 && !readable(text)
	switch {
	case hash || bareHash.MatchString(text):
		r.opaque(models.SignatureOpaque, "it is a hash, which can stand for anything", "Sign a hash")
		if hash {
			text = hexutil.Encode(data)
		}
		r.sum.Text = strings.TrimSpace(text)
		return
	case !readable(text):
		r.opaque(models.SignatureOpaque, "it is binary data, not text", "Sign binary data")
		r.sum.Text = clip(hexutil.Encode(data))
		return
	}
	r.sum.Kind, r.sum.Description, r.sum.Text = models.SignatureText, "Sign a text message", text
	if len(text) > maxText {
		r.sum.Text = strings.ToValidUTF8(text[:maxText], "")
		r.warn("the message is longer than %d characters; the report shows only its beginning", maxText)
	}
	if hidden(text) {
		r.out.Facts.Problems = append(r.out.Facts.Problems, interfaces.SignatureProblem{Path: "message", Message: "contains invisible or direction-changing characters", Misleading: true})
	}
	r.signIn(text)
}

func readable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if unicode.IsControl(c) && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}

// hidden reports characters that change how a text looks without being
// visible. The zero-width joiner is allowed: emoji use it.
func hidden(s string) bool {
	for _, c := range s {
		switch {
		case unicode.Is(unicode.Bidi_Control, c), c == '\u200b', c == '\u2060', c == '\ufeff', c >= 0xe0000 && c <= 0xe007f:
			return true
		}
	}
	return false
}

var signInPhrase = regexp.MustCompile(`(?i) wants you to sign in with your ethereum account`)

var anyAddress = regexp.MustCompile(`0x[0-9a-fA-F]{40}`)

// signIn recognizes EIP-4361 messages. It looks for the phrase wallets key
// on instead of the full grammar, so a slightly malformed copy cannot dodge
// the site check.
func (r *reader) signIn(text string) {
	at := signInPhrase.FindStringIndex(text)
	if at == nil {
		return
	}
	i := at[0]
	before := strings.Fields(text[:i])
	if len(before) == 0 {
		return
	}
	d := &models.SignInDetails{Domain: before[len(before)-1], Address: anyAddress.FindString(text[i:])}
	if _, rest, ok := strings.Cut(d.Domain, "://"); ok {
		d.Domain = rest
	}
	for _, line := range strings.Split(text[i:], "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), ": ")
		if !ok {
			continue
		}
		switch key {
		case "URI":
			d.URI = clip(val)
		case "Chain ID":
			d.ChainID = clip(val)
		case "Expiration Time":
			d.ExpiresAt = clip(val)
		}
	}
	// domain line, address, blank, statement, blank
	if lines := strings.Split(text[i:], "\n"); len(lines) > 3 && lines[2] == "" && !strings.HasPrefix(lines[3], "URI: ") {
		d.Statement = lines[3]
	}
	r.sum.Kind, r.sum.Standard, r.sum.SignIn = models.SignatureSignIn, "eip4361", d
	r.sum.Description = "Sign in to " + logging.Sanitize(d.Domain, 100)
	if d.Address != "" && common.HexToAddress(d.Address) != r.in.From {
		r.warn("the sign-in message is for account %s, not for the signing account", d.Address)
	}
	if r.out.Facts.OriginHost == "" {
		r.warn("the site that asked is not known, so the domain in the sign-in message was not checked")
	}
}

// ---------------------------------------------------------------------------
// Reading rendered values

func param(ps []models.DecodedParam, name string) (any, bool) {
	for _, p := range ps {
		if p.Name == name {
			return p.Value, true
		}
	}
	return nil, false
}

// structs returns v as a list of structs: v itself, or its elements.
func structs(v any) [][]models.DecodedParam {
	switch x := v.(type) {
	case []models.DecodedParam:
		return [][]models.DecodedParam{x}
	case []any:
		var out [][]models.DecodedParam
		for _, e := range x {
			if s, ok := e.([]models.DecodedParam); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func collectStructs(v any, out *[][]models.DecodedParam) {
	switch x := v.(type) {
	case []models.DecodedParam:
		*out = append(*out, x)
	case []any:
		for _, e := range x {
			collectStructs(e, out)
		}
	}
}

func bigOf(ps []models.DecodedParam, name string) *big.Int {
	v, _ := param(ps, name)
	if b, ok := core.AsBig(v); ok {
		return b
	}
	return new(big.Int)
}

// addrOf returns a checksummed address; an unreadable one becomes the zero
// address (the parser has reported it).
func addrOf(ps []models.DecodedParam, name string) string {
	v, _ := param(ps, name)
	a, _ := core.AsAddress(v)
	return a.Hex()
}

func (r *reader) addr(name string) string  { return addrOf(r.msg, name) }
func (r *reader) big(name string) *big.Int { return bigOf(r.msg, name) }
func (r *reader) list(name string) [][]models.DecodedParam {
	v, _ := param(r.msg, name)
	return structs(v)
}

func (r *reader) bool(name string) bool {
	v, _ := param(r.msg, name)
	b, _ := core.AsBool(v)
	return b
}

// withAmount fills a grant's amount. An amount that cannot be read stays
// empty: it must not look like zero, which would mean a revocation.
func withAmount(g models.ApprovalGrant, ps []models.DecodedParam, name string, unlimited *big.Int) models.ApprovalGrant {
	v, _ := param(ps, name)
	if b, ok := core.AsBig(v); ok {
		g.Amount, g.Unlimited, g.Revocation = models.QuantityFromBig(b), b.Cmp(unlimited) == 0, b.Sign() == 0
	}
	return g
}

func u64(v *big.Int) *uint64 {
	if !v.IsUint64() {
		return nil
	}
	x := v.Uint64()
	return &x
}
