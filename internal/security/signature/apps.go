package signature

import (
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/logging"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/known"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// Messages of single applications that do not follow a token standard.

const hyperliquidPrefix = "HyperliquidTransaction:"

// Only these addresses belong to the applications themselves. Requests for
// their messages from anywhere else are what a phishing site does.
var (
	hyperliquidSites = []string{"hyperliquid.xyz"}
	polymarketSites  = []string{"polymarket.com"}
	blurSites        = []string{"blur.io"}
)

// swapTerms reads what a Permit2 transfer with extra terms pays out. UniswapX
// orders list it as "outputs"; the contract that gets the tokens checks it.
func (r *reader) swapTerms() {
	var terms [][]models.DecodedParam
	collectStructs(anyWitness(r.msg), &terms)
	for _, w := range terms {
		outs := structs(value(w, "outputs"))
		if outs == nil {
			outs = structs(value(w, "baseOutputs"))
		}
		if len(outs) == 0 {
			continue
		}
		signer := r.in.From.Hex()
		o := interfaces.SignedOrder{Offerer: signer}
		for _, d := range r.list("permitted") {
			o.Outgoing = append(o.Outgoing, models.SignedAsset{Asset: models.AssetRef{Kind: models.AssetERC20, Address: addrOf(d, "token")}, Amount: models.QuantityFromBig(bigOf(d, "amount")), From: signer})
		}
		var pays []models.SignedAsset
		for _, out := range outs {
			if _, ok := param(out, "recipient"); !ok {
				return // not a list of payments
			}
			asset := currency(addrOf(out, "token"))
			if common.HexToAddress(asset.Address) == (common.Address{}) {
				asset = models.AssetRef{Kind: models.AssetNative}
			}
			pays = append(pays, models.SignedAsset{Asset: asset, Amount: models.QuantityFromBig(lowest(out)), To: addrOf(out, "recipient")})
		}
		r.sum.Standard = "uniswapx"
		r.sum.Description = "Sell tokens on UniswapX"
		r.oneOrder(o, pays...)
		return
	}
}

// lowest returns the least that an output can pay.
func lowest(out []models.DecodedParam) *big.Int {
	var least *big.Int
	for _, name := range []string{"startAmount", "endAmount", "minAmount", "amount"} {
		if _, ok := param(out, name); !ok {
			continue
		}
		if n := bigOf(out, name); least == nil || n.Cmp(least) < 0 {
			least = n
		}
	}
	if least == nil {
		return new(big.Int)
	}
	return least
}

func value(ps []models.DecodedParam, name string) any { v, _ := param(ps, name); return v }

// anyWitness returns the application's own part of a Permit2 message, which
// is its last field.
func anyWitness(msg []models.DecodedParam) any {
	if len(msg) == 0 {
		return nil
	}
	return msg[len(msg)-1].Value
}

// act records what a message does at another application.
func (r *reader) act(kind models.SignatureKind, app string, sites []string, severity models.Severity, text string, subjects ...string) {
	r.sum.Kind, r.sum.Standard = kind, strings.ToLower(app)
	r.sum.Description = text
	r.out.Facts.Actions = append(r.out.Facts.Actions, interfaces.AppAction{App: app, Sites: sites, Severity: severity, Text: text, Subjects: subjects})
}

// hyperliquid reads the messages with which people move money at Hyperliquid.
// They carry amounts and addresses as text, and no gas or token contract.
func (r *reader) hyperliquid(t *typed) {
	const app = "Hyperliquid"
	text := func(name string) string {
		s, _ := value(r.msg, name).(string)
		return logging.Sanitize(s, 100)
	}
	to := text("destination")
	other := common.HexToAddress(to) != r.in.From
	switch kind := strings.TrimPrefix(t.primary, hyperliquidPrefix); kind {
	case "UsdSend", "SpotSend", "Withdraw", "SendAsset":
		what := text("amount") + " USDC"
		if s := text("token"); s != "" {
			what = text("amount") + " " + strings.SplitN(s, ":", 2)[0]
		}
		if !other {
			r.act(models.SignatureTokenTransfer, app, hyperliquidSites, models.SeverityInfo, fmt.Sprintf("Move %s from Hyperliquid to your own address", what))
			return
		}
		r.act(models.SignatureTokenTransfer, app, hyperliquidSites, models.SeverityMedium, fmt.Sprintf("Send %s from your Hyperliquid account to %s", what, to), to)
	case "ApproveAgent":
		agent := r.addr("agentAddress")
		r.act(models.SignatureAccountPermission, app, hyperliquidSites, models.SeverityMedium, fmt.Sprintf("Let %s trade with everything in your Hyperliquid account", agent), agent)
	case "ApproveBuilderFee":
		r.act(models.SignatureAccountPermission, app, hyperliquidSites, models.SeverityLow, fmt.Sprintf("Let %s charge up to %s on your trades at Hyperliquid", r.addr("builder"), text("maxFeeRate")), r.addr("builder"))
	case "ConvertToMultiSigUser":
		var signers struct {
			AuthorizedUsers []string `json:"authorizedUsers"`
		}
		s, _ := value(r.msg, "signers").(string)
		_ = json.Unmarshal([]byte(s), &signers)
		who := "other accounts"
		if len(signers.AuthorizedUsers) > 0 {
			who = logging.Sanitize(strings.Join(signers.AuthorizedUsers[:min(len(signers.AuthorizedUsers), 5)], ", "), 250)
		}
		r.act(models.SignatureAccountPermission, app, hyperliquidSites, models.SeverityCritical, "Hand your Hyperliquid account over to "+who)
	default:
		r.unknown(t)
	}
}

// polymarketLogin reads the message that opens a trading session at
// Polymarket. It is a sign-in like any other, except that it does not name the
// site.
func (r *reader) polymarketLogin() {
	r.sum.Kind, r.sum.Standard = models.SignatureSignIn, "polymarket"
	r.sum.SignIn = &models.SignInDetails{Domain: polymarketSites[0], Address: r.addr("address")}
	r.sum.Description = "Sign in to Polymarket"
	r.out.Facts.Sites = polymarketSites
	if r.out.Facts.OriginHost == "" {
		r.warn("the site that asked is not known; only polymarket.com itself should ask for this message")
	}
}

var (
	loginWords = regexp.MustCompile(`(?i)\b(sign(ing)?[- ]?in|log(ging)?[- ]?in|welcome to|authenticat\w*|verify (that )?(you|your|my|this|wallet|ownership)|prove (that )?(you|your|my|ownership)|terms of (service|use))\b`)
	hostWords  = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:com|io|xyz|org|net|app|fi|finance|exchange|trade|market|markets|money|network|gg|co|me|so|art|fun|world|zone|pro|eth\.limo|us|dev|ai|foundation)\b`)
)

// brands are applications whose older sign-in messages name them without
// giving a web address.
var brands = map[string]string{
	"opensea": "opensea.io", "blur": "blur.io", "rarible": "rarible.com", "looksrare": "looksrare.org", "magic eden": "magiceden.io",
	"polymarket": "polymarket.com", "hyperliquid": "hyperliquid.xyz", "dydx": "dydx.trade", "galxe": "galxe.com", "zora": "zora.co",
	"uniswap": "uniswap.org", "foundation": "foundation.app", "premint": "premint.xyz", "snapshot": "snapshot.org", "manifold": "manifold.xyz",
}

var welcome = regexp.MustCompile(`(?i)\b(?:welcome to|sign(?:ing)?[- ]?in (?:to|with)|log(?:ging)?[- ]?in to)\s+([a-z0-9]+(?: [a-z0-9]+)?)`)

// login looks for the sites that an ordinary text message signs in to.
func (r *reader) login(text string) {
	if !loginWords.MatchString(text) {
		return
	}
	seen := map[string]bool{}
	add := func(site string) {
		if site = strings.ToLower(site); !seen[site] && len(r.out.Facts.Sites) < 8 {
			seen[site] = true
			r.out.Facts.Sites = append(r.out.Facts.Sites, site)
		}
	}
	for _, h := range hostWords.FindAllString(text, 8) {
		add(h)
	}
	for _, m := range welcome.FindAllStringSubmatch(text, 4) {
		name := strings.ToLower(m[1])
		first, _, _ := strings.Cut(name, " ")
		if s := brands[name]; s != "" {
			add(s)
		} else if s := brands[first]; s != "" {
			add(s)
		}
	}
	if len(r.out.Facts.Sites) > 0 && r.out.Facts.OriginHost == "" {
		r.warn("the site that asked is not known, so the sites named in the message were not compared with it")
	}
}

// atHome reports whether host belongs to one of the sites.
func atHome(host string, sites []string) bool {
	host, _, _ = strings.Cut(strings.ToLower(host), ":")
	for _, s := range sites {
		if host == s || strings.HasSuffix(host, "."+s) || strings.HasSuffix(s, "."+host) {
			return true
		}
	}
	return false
}

// --- TXS-SIGN-011 -----------------------------------------------------------

var appActionMeta = models.RuleMetadata{
	ID: "TXS-SIGN-011", Name: "Message acts on your account at an exchange",
	Description:        "The message moves money, places an order, or hands over control at an exchange. No transaction shows up in the wallet, and the exchange carries it out for whoever has the signature.",
	Category:           models.CategorySignature,
	DefaultSeverity:    models.SeverityMedium,
	DefaultConfidence:  models.ConfidenceHigh,
	Mitigation:         "Sign only on the exchange's own site, and only if you started this there.",
	FalsePositiveNotes: "Trading tools that work with the exchange ask for the same messages. Severity is low when the exchange's own site asks, except for handing the account over. TxShield knows the messages of Hyperliquid and the listings of Blur, whose prices nobody can read from the message.",
	References:         []string{"https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/exchange-endpoint"},
}

func appActions(meta models.RuleMetadata, s *interfaces.SignatureFacts, _ *interfaces.AnalysisContext) []models.Finding {
	var out []models.Finding
	for i, a := range s.Actions {
		if a.Severity <= models.SeverityInfo {
			continue
		}
		f := core.NewFinding(meta, fmt.Sprint(i))
		f.Severity, f.Subjects = a.Severity, a.Subjects
		f.Description = a.Text + "."
		switch home := atHome(s.OriginHost, a.Sites); {
		case home && a.Severity < models.SeverityCritical:
			f.Severity = models.SeverityLow
		case !home && s.OriginHost != "":
			f.Description += fmt.Sprintf(" %s is asking for this, which is not a site of %s.", logging.Sanitize(s.OriginHost, 100), a.App)
		}
		out = append(out, f)
	}
	return out
}

// enforced reports whether the extra terms of a Permit2 transfer can be relied
// on: a well-known contract gets the tokens, or at least one that shows its
// source code.
func enforced(ac *interfaces.AnalysisContext, spender string) bool {
	a := common.HexToAddress(spender)
	if known.Name(ac.Tx.ChainID, a) != "" {
		return true
	}
	info := ac.Contracts[a]
	return info != nil && info.IsContract && info.Verified != nil && *info.Verified
}
