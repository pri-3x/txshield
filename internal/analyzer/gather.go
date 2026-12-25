package analyzer

import (
	"context"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"

	"github.com/pri-3x/txshield/internal/evm"
	"github.com/pri-3x/txshield/internal/security/core"
	"github.com/pri-3x/txshield/internal/security/known"
	"github.com/pri-3x/txshield/pkg/interfaces"
	"github.com/pri-3x/txshield/pkg/models"
)

// gathered is the chain context (contract facts and reputation) for a set of
// addresses.
type gathered struct {
	contracts       map[common.Address]*models.ContractInfo
	reputation      map[common.Address][]models.ReputationRecord
	repWarnings     []string
	inspectFailures int
	source          sourceLookups
	grants          grantFacts
	prices          map[common.Address]interfaces.TokenPrice
}

// wanted says which facts gather looks up besides those about addresses.
type wanted struct {
	source map[common.Address]bool
	grants []models.ApprovalGrant
	// holdings are balances to read, and priced tokens to look up the market
	// price of, because an order offers or asks for them.
	holdings []interfaces.Holding
	priced   []common.Address
}

// grantFacts is what a token permission is measured against.
type grantFacts struct {
	supply          map[common.Address]*big.Int
	balance         map[interfaces.Holding]*big.Int
	supplyFailures  int
	balanceFailures int
}

// sourceLookups counts source code lookups by outcome.
type sourceLookups struct{ answered, uncovered, failed int }

func (s *sourceLookups) add(o sourceLookups) {
	s.answered += o.answered
	s.uncovered += o.uncovered
	s.failed += o.failed
}

// covered reports whether the registries know this chain, as far as this
// analysis can tell.
func (s sourceLookups) covered() bool { return s.uncovered == 0 || s.answered > 0 }

// maxSourceLookups bounds how many contracts of one request are looked up.
const maxSourceLookups = 16

// sourceCandidates returns the addresses whose source code matters: what the
// transaction calls, and what it gives token permissions to.
func sourceCandidates(tx *models.Transaction, decoded *models.DecodedCall, grants []models.ApprovalGrant) map[common.Address]bool {
	out := map[common.Address]bool{}
	add := func(a common.Address) {
		if a != (common.Address{}) && len(out) < maxSourceLookups {
			out[a] = true
		}
	}
	for _, c := range core.TopCalls(tx, decoded) {
		add(c.To)
	}
	for _, g := range grants {
		if !g.Revocation {
			add(common.HexToAddress(g.Spender))
		}
	}
	core.Walk(tx, decoded, func(f core.Frame) {
		if f.Call.CallType == models.CallTypeCall && f.Call.Target != "" {
			add(common.HexToAddress(f.Call.Target))
		}
	})
	delete(out, tx.From)
	return out
}

// lookUpSource sets info.Verified and the contract's name. For a proxy it is
// the implementation that matters, because that is the code that runs.
func (a *Analyzer) lookUpSource(ctx context.Context, chainID uint64, addr common.Address, info *models.ContractInfo) sourceLookups {
	if a.d.Verifier == nil || !info.IsContract {
		return sourceLookups{}
	}
	if info.Implementation != "" {
		addr = common.HexToAddress(info.Implementation)
	}
	s, err := a.d.Verifier.Lookup(ctx, chainID, addr)
	switch {
	case err != nil:
		return sourceLookups{failed: 1}
	case s == nil:
		return sourceLookups{uncovered: 1}
	}
	verified := s.Verified
	info.Verified, info.Name = &verified, s.Name
	return sourceLookups{answered: 1}
}

// gather looks up reputation and contract facts for addrs in parallel, the
// source code of contracts, the supply and the owner's balance of the tokens in
// grants, and market prices.
func (a *Analyzer) gather(ctx context.Context, chainID uint64, addrs []common.Address, block uint64, want wanted) gathered {
	g := gathered{contracts: map[common.Address]*models.ContractInfo{}, reputation: map[common.Address][]models.ReputationRecord{}}
	var wg sync.WaitGroup
	if a.d.Reputation != nil && len(addrs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.reputation, g.repWarnings = a.d.Reputation.LookupAll(ctx, chainID, addrs)
		}()
	}
	if a.d.Inspector != nil && len(addrs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.contracts, g.inspectFailures, g.source = a.inspect(ctx, chainID, addrs, block, want.source)
		}()
	}
	if a.d.Chains != nil && len(want.grants)+len(want.holdings) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.grants = a.grantFacts(ctx, chainID, block, want.grants, want.holdings)
		}()
	}
	if len(want.priced) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g.prices = a.prices(ctx, chainID, block, want.priced)
		}()
	}
	wg.Wait()
	if g.reputation == nil {
		g.reputation = map[common.Address][]models.ReputationRecord{}
	}
	return g
}

func (g *gathered) merge(o gathered) {
	for k, v := range o.contracts {
		g.contracts[k] = v
	}
	for k, v := range o.reputation {
		g.reputation[k] = v
	}
	for _, w := range o.repWarnings {
		if !slices.Contains(g.repWarnings, w) {
			g.repWarnings = append(g.repWarnings, w)
		}
	}
	g.inspectFailures += o.inspectFailures
	g.source.add(o.source)
}

func (g *gathered) warnings() []string {
	out := append([]string{}, g.repWarnings...)
	if g.inspectFailures > 0 {
		out = append(out, fmt.Sprintf("contract facts unavailable for %d address(es); rules that need them were skipped", g.inspectFailures))
	}
	if n := g.grants.supplyFailures; n > 0 {
		out = append(out, fmt.Sprintf("the supply of %d token(s) could not be read; an approval of more than exists may not be pointed out", n))
	}
	if n := g.grants.balanceFailures; n > 0 {
		out = append(out, fmt.Sprintf("the balance of %d token(s) could not be read; a permission for everything the wallet holds may not be pointed out", n))
	}
	if g.source.failed > 0 {
		out = append(out, fmt.Sprintf("source code of %d contract(s) could not be looked up right now", g.source.failed))
	}
	return out
}

// limitAddresses returns the addresses in a stable order, bounded by
// MaxAddresses (adversarial calldata can reference thousands).
func (a *Analyzer) limitAddresses(roles core.AddressRoles) []common.Address {
	addrs := make([]common.Address, 0, len(roles))
	for addr := range roles {
		addrs = append(addrs, addr)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Hex() < addrs[j].Hex() })
	if len(addrs) > a.d.MaxAddresses {
		addrs = addrs[:a.d.MaxAddresses]
	}
	return addrs
}

// missing returns the addresses in all that are not in have.
func missing(all, have []common.Address) []common.Address {
	set := make(map[common.Address]bool, len(have))
	for _, h := range have {
		set[h] = true
	}
	var out []common.Address
	for _, x := range all {
		if !set[x] {
			out = append(out, x)
		}
	}
	return out
}

// Token metadata limits: display hints are not worth slowing a report down.
const (
	maxTokenMetadata     = 16
	tokenMetadataTimeout = 3 * time.Second
	tokenMetaConcurrency = 8
)

// grantFacts reads the total supply of the tokens that grants give a limited
// amount of, and what their owners hold, and counts what could not be read.
// Both are read at the block of the analysis and not cached, because they
// change.
func (a *Analyzer) grantFacts(ctx context.Context, chainID, block uint64, grants []models.ApprovalGrant, more []interfaces.Holding) grantFacts {
	held := more[:min(len(more), maxTokenMetadata):min(len(more), maxTokenMetadata)]
	for _, g := range grants {
		h := interfaces.Holding{Owner: common.HexToAddress(g.Owner), Token: common.HexToAddress(g.Token)}
		if g.Amount == "" || g.Unlimited || g.Revocation || h.Token == (common.Address{}) || slices.Contains(held, h) {
			continue
		}
		if len(held) >= maxTokenMetadata {
			break
		}
		held = append(held, h)
	}
	if len(held) == 0 {
		return grantFacts{}
	}
	var tokens []common.Address
	for _, h := range held {
		if !slices.Contains(tokens, h.Token) {
			tokens = append(tokens, h.Token)
		}
	}
	reader, err := a.d.Chains.Reader(chainID)
	if err != nil {
		return grantFacts{supplyFailures: len(tokens), balanceFailures: len(tokens)}
	}
	var blk *big.Int
	if block > 0 {
		blk = new(big.Int).SetUint64(block)
	}
	ctx, cancel := context.WithTimeout(ctx, tokenMetadataTimeout)
	defer cancel()
	out := grantFacts{supply: map[common.Address]*big.Int{}, balance: map[interfaces.Holding]*big.Int{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	read := func(get func() (*big.Int, error), failures *int, keep func(*big.Int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, err := get()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				*failures++
			} else if v != nil {
				keep(v)
			}
		}()
	}
	for _, token := range tokens { // at most maxTokenMetadata
		read(func() (*big.Int, error) { return evm.TotalSupply(ctx, reader, token, blk) }, &out.supplyFailures,
			func(v *big.Int) { out.supply[token] = v })
	}
	for _, h := range held { // at most maxTokenMetadata
		read(func() (*big.Int, error) { return evm.TokenBalance(ctx, reader, h.Token, h.Owner, blk) }, &out.balanceFailures,
			func(v *big.Int) { out.balance[h] = v })
	}
	wg.Wait()
	return out
}

// prices reads market prices. They only ever add a finding, so failing to read
// them is not worth a warning, and one slow endpoint must not hold up a report.
func (a *Analyzer) prices(ctx context.Context, chainID, block uint64, tokens []common.Address) map[common.Address]interfaces.TokenPrice {
	if a.d.Chains == nil {
		return nil
	}
	reader, err := a.d.Chains.Reader(chainID)
	if err != nil {
		return nil
	}
	var blk *big.Int
	if block > 0 {
		blk = new(big.Int).SetUint64(block)
	}
	ctx, cancel := context.WithTimeout(ctx, tokenMetadataTimeout)
	defer cancel()
	out, err := evm.Prices(ctx, reader, chainID, tokens, blk)
	if err != nil {
		return nil
	}
	return out
}

// tradedTokens returns the tokens to price for a simulated transaction: those
// that change hands when the sender both gives and gets something, and those
// that leave.
func tradedTokens(owner common.Address, sim *models.SimulationResult) []common.Address {
	if sim == nil || sim.Status != models.SimSuccess {
		return nil
	}
	var out []common.Address
	leaves := false
	for _, b := range sim.BalanceChanges {
		if common.HexToAddress(b.Owner) != owner {
			continue
		}
		leaves = leaves || strings.HasPrefix(string(b.Delta), "-")
		if b.Asset.Kind == models.AssetERC20 {
			out = append(out, common.HexToAddress(b.Asset.Address))
		}
	}
	if !leaves {
		return nil
	}
	return out
}

type tokenMeta struct {
	symbol   string
	decimals *uint8
}

// tokenCache keeps token symbols/decimals per (chain, token). They are
// display hints only (never read by rules), so caching them across blocks is
// acceptable.
type tokenCache struct {
	mu  sync.Mutex
	max int
	m   map[string]tokenMeta
}

func newTokenCache(maxEntries int) *tokenCache {
	return &tokenCache{max: maxEntries, m: map[string]tokenMeta{}}
}

func tokenKey(chainID uint64, addr common.Address) string {
	return fmt.Sprintf("%d/%s", chainID, addr.Hex())
}

func (c *tokenCache) get(chainID uint64, addr common.Address) (tokenMeta, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[tokenKey(chainID, addr)]
	return v, ok
}

func (c *tokenCache) put(chainID uint64, addr common.Address, v tokenMeta) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for k := range c.m { // random eviction (map order is randomized)
			delete(c.m, k)
			break
		}
	}
	c.m[tokenKey(chainID, addr)] = v
}

// fetchTokenMeta reads symbol and decimals of simulated token assets. It only
// reads sim, so it may run while rules evaluate.
func (a *Analyzer) fetchTokenMeta(ctx context.Context, chainID uint64, sim *models.SimulationResult) map[common.Address]tokenMeta {
	if sim == nil {
		return nil
	}
	refs := make([]*models.AssetRef, 0, len(sim.AssetTransfers)+len(sim.BalanceChanges))
	for i := range sim.AssetTransfers {
		refs = append(refs, &sim.AssetTransfers[i].Asset)
	}
	for i := range sim.BalanceChanges {
		refs = append(refs, &sim.BalanceChanges[i].Asset)
	}
	return a.tokenMetaFor(ctx, chainID, sim.BlockNumber, refs)
}

// tokenMetaFor reads symbol and decimals from the token contracts
// themselves, in parallel and cached. These are self-reported, can be
// spoofed, and are only display hints (the API schema and UI label them
// unverified); rules never read them. Failures leave the fields empty.
func (a *Analyzer) tokenMetaFor(ctx context.Context, chainID, block uint64, refs []*models.AssetRef) map[common.Address]tokenMeta {
	if a.d.Chains == nil {
		return nil
	}
	var order []common.Address
	seen := map[common.Address]bool{}
	for _, ref := range refs {
		if ref.Kind == models.AssetNative || !common.IsHexAddress(ref.Address) || len(order) >= maxTokenMetadata {
			continue
		}
		addr := common.HexToAddress(ref.Address)
		if !seen[addr] {
			seen[addr] = true
			order = append(order, addr)
		}
	}
	if len(order) == 0 {
		return nil
	}
	out := make(map[common.Address]tokenMeta, len(order))
	var todo []common.Address
	for _, addr := range order {
		if m, ok := a.tokens.get(chainID, addr); ok {
			out[addr] = m
		} else {
			todo = append(todo, addr)
		}
	}
	if len(todo) == 0 {
		return out
	}
	reader, err := a.d.Chains.Reader(chainID)
	if err != nil {
		return out
	}
	var blk *big.Int
	if block > 0 {
		blk = new(big.Int).SetUint64(block)
	}
	mctx, cancel := context.WithTimeout(ctx, tokenMetadataTimeout)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, tokenMetaConcurrency)
	for _, addr := range todo {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-mctx.Done():
				return
			}
			symbol, decimals, err := evm.TokenMetadata(mctx, reader, addr, blk)
			if err != nil {
				return
			}
			m := tokenMeta{symbol, decimals}
			a.tokens.put(chainID, addr, m)
			mu.Lock()
			out[addr] = m
			mu.Unlock()
		}()
	}
	wg.Wait()
	return out
}

// describeGrants fills in the display fields of permissions.
func (a *Analyzer) describeGrants(ctx context.Context, chainID, block uint64, grants []models.ApprovalGrant, balance map[interfaces.Holding]*big.Int) {
	refs := make([]*models.AssetRef, len(grants))
	for i := range grants {
		g := &grants[i]
		kind := models.AssetERC20
		if g.Approved != nil || g.TokenID != "" || g.Kind == models.ApprovalAmbiguous {
			kind = models.AssetERC721 // no decimals: the number may be an NFT's ID
		}
		refs[i] = &models.AssetRef{Kind: kind, Address: g.Token}
		g.SpenderName = known.Name(chainID, common.HexToAddress(g.Spender))
		if b := balance[interfaces.Holding{Owner: common.HexToAddress(g.Owner), Token: common.HexToAddress(g.Token)}]; b != nil && kind == models.AssetERC20 {
			g.Balance = models.QuantityFromBig(b)
		}
	}
	meta := a.tokenMetaFor(ctx, chainID, block, refs)
	for i, ref := range refs {
		applyMeta(ref, meta)
		grants[i].Symbol, grants[i].Decimals = ref.Symbol, ref.Decimals
	}
}

// applyTokenMeta fills Symbol and Decimals on simulated token assets.
func applyTokenMeta(sim *models.SimulationResult, meta map[common.Address]tokenMeta) {
	if len(meta) == 0 {
		return
	}
	for i := range sim.AssetTransfers {
		applyMeta(&sim.AssetTransfers[i].Asset, meta)
	}
	for i := range sim.BalanceChanges {
		applyMeta(&sim.BalanceChanges[i].Asset, meta)
	}
}

func applyMeta(ref *models.AssetRef, meta map[common.Address]tokenMeta) {
	if ref.Kind == models.AssetNative || !common.IsHexAddress(ref.Address) {
		return
	}
	m, ok := meta[common.HexToAddress(ref.Address)]
	if !ok {
		return
	}
	ref.Symbol = m.symbol
	// Decimals only make sense for fungible tokens.
	if ref.Kind == models.AssetERC20 {
		ref.Decimals = m.decimals
	}
}
