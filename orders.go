package pmfast

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

const (
	CTFExchangeAddress        = "0xE111180000d2663C0091e4f400237545B87B996B"
	NegRiskCTFExchangeAddress = "0xe2222d279d744050d28e00520010520000310F59"
)

var fixed6 = big.NewInt(1_000_000)
var tickRatCache sync.Map // map[string]*big.Rat (immutable values)

func cachedRat(s string) (*big.Rat, bool) {
	if v, ok := tickRatCache.Load(s); ok {
		if r, ok2 := v.(*big.Rat); ok2 && r != nil {
			// Return a copy so callers can safely mutate.
			return new(big.Rat).Set(r), true
		}
	}
	return nil, false
}

func storeRat(s string, r *big.Rat) {
	if r == nil {
		return
	}
	// Store an immutable copy.
	tickRatCache.Store(s, new(big.Rat).Set(r))
}

func FixedFromDecimal(s string, decimals uint) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty decimal")
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, errors.New("invalid decimal")
	}
	if decimals > 77 {
		// 10^78 doesn't fit in uint256; keep this small and sane.
		return nil, errors.New("decimals too large")
	}
	var scale *big.Int
	if decimals == 6 {
		// Hot path: avoid Exp allocations for fixed6.
		scale = fixed6
	} else {
		scale = new(big.Int).Exp(big.NewInt(10), new(big.Int).SetUint64(uint64(decimals)), nil)
	}
	r.Mul(r, new(big.Rat).SetInt(scale))
	if !r.IsInt() {
		return nil, errors.New("too many decimal places for given scale")
	}
	return r.Num(), nil
}

func Fixed6FromDecimal(s string) (*big.Int, error) { return FixedFromDecimal(s, 6) }

// FixedFromDecimalFloor parses s as a decimal and returns floor(s * 10^decimals).
// This is useful for external inputs where extra precision should be rounded down
// rather than rejected.
func FixedFromDecimalFloor(s string, decimals uint) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty decimal")
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, errors.New("invalid decimal")
	}
	if decimals > 77 {
		return nil, errors.New("decimals too large")
	}
	var scale *big.Int
	if decimals == 6 {
		// Hot path: avoid Exp allocations for fixed6.
		scale = fixed6
	} else {
		scale = new(big.Int).Exp(big.NewInt(10), new(big.Int).SetUint64(uint64(decimals)), nil)
	}
	r.Mul(r, new(big.Rat).SetInt(scale))
	// floor(r) for positive numbers; for negative, this truncates toward zero (acceptable here).
	return new(big.Int).Quo(r.Num(), r.Denom()), nil
}

func Fixed6FromDecimalFloor(s string) (*big.Int, error) { return FixedFromDecimalFloor(s, 6) }

// PriceFixed6FromTick parses price and tickSize, snaps price down to the nearest tick,
// then returns the price in fixed6 (1e6).
//
// Examples:
// - price="0.523", tickSize="0.01" => 0.52
// - price="0.5",   tickSize="0.1"  => 0.5
// - price="0.50009", tickSize="0.0001" => 0.5000
func PriceFixed6FromTick(price, tickSize string) (*big.Int, error) {
	price = strings.TrimSpace(price)
	tickSize = strings.TrimSpace(tickSize)
	if price == "" || tickSize == "" {
		return nil, errors.New("price and tickSize are required")
	}

	// Fast path: tickSize is an exact power-of-10 decimal that is representable in fixed6.
	// Examples: 1, 0.1, 0.01, 0.001, 10, 100, 0.0100.
	//
	// For these ticks, snapping in fixed6 is exact and avoids big.Rat churn:
	// snappedFixed6 = floor(floor(price*1e6) / tickFixed6) * tickFixed6
	if tickFixed6, ok := tickFixed6PowerOfTen(tickSize); ok {
		pFixed6, err := Fixed6FromDecimalFloor(price)
		if err != nil {
			return nil, err
		}
		if tickFixed6.Sign() <= 0 {
			return nil, errors.New("invalid tickSize")
		}
		out := new(big.Int).Quo(pFixed6, tickFixed6)
		out.Mul(out, tickFixed6)
		return out, nil
	}

	p, ok := new(big.Rat).SetString(price)
	if !ok {
		return nil, errors.New("invalid price")
	}
	var t *big.Rat
	if tr, ok := cachedRat(tickSize); ok {
		t = tr
	} else {
		tr, ok := new(big.Rat).SetString(tickSize)
		if !ok || tr.Sign() <= 0 {
			return nil, errors.New("invalid tickSize")
		}
		storeRat(tickSize, tr)
		t = tr
	}

	// steps = floor(price / tick)
	steps := new(big.Rat).Quo(p, t)
	n := new(big.Int).Quo(steps.Num(), steps.Denom())

	// snapped = n * tick
	snapped := new(big.Rat).Mul(new(big.Rat).SetInt(n), t)

	// Convert snapped price to fixed6 by floor(snapped * 1e6).
	snapped.Mul(snapped, new(big.Rat).SetInt(fixed6))
	out := new(big.Int).Quo(snapped.Num(), snapped.Denom())
	return out, nil
}

// tickFixed6PowerOfTen parses tickSize and returns (tickSize * 1e6) as an integer
// if and only if tickSize is an exact power of ten (10^k) and is representable
// in fixed6 (i.e., tickSize >= 1e-6).
//
// Accepted forms:
// - "1", "1.0", "10", "100.000"
// - "0.1", "0.01", "0.0100", "0.001"
func tickFixed6PowerOfTen(tickSize string) (*big.Int, bool) {
	if tickSize == "" {
		return nil, false
	}
	// Reject scientific notation and signs for simplicity.
	for i := 0; i < len(tickSize); i++ {
		switch tickSize[i] {
		case 'e', 'E', '+', '-':
			return nil, false
		}
	}

	intPart := tickSize
	fracPart := ""
	if dot := strings.IndexByte(tickSize, '.'); dot >= 0 {
		intPart = tickSize[:dot]
		fracPart = tickSize[dot+1:]
	}
	if intPart == "" {
		intPart = "0"
	}
	if intPart != "0" {
		// Must be 1 followed by zeros, with an optional all-zero fractional part.
		if intPart[0] != '1' {
			return nil, false
		}
		for i := 1; i < len(intPart); i++ {
			if intPart[i] != '0' {
				return nil, false
			}
		}
		for i := 0; i < len(fracPart); i++ {
			if fracPart[i] != '0' {
				return nil, false
			}
		}
		exp := len(intPart) - 1 // 10^exp
		return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(6+exp)), nil), true
	}

	// intPart == "0": must look like 0.00..0100..0 (single '1' in fractional part).
	if fracPart == "" {
		return nil, false
	}
	// Trim trailing zeros (0.0100 == 0.01).
	for len(fracPart) > 0 && fracPart[len(fracPart)-1] == '0' {
		fracPart = fracPart[:len(fracPart)-1]
	}
	if fracPart == "" {
		return nil, false
	}
	leadingZeros := 0
	for leadingZeros < len(fracPart) && fracPart[leadingZeros] == '0' {
		leadingZeros++
	}
	if leadingZeros >= len(fracPart) || fracPart[leadingZeros] != '1' {
		return nil, false
	}
	// All remaining digits after the '1' must be zero (though we trimmed trailing zeros,
	// so this really means there must not be any more digits).
	if leadingZeros != len(fracPart)-1 {
		return nil, false
	}

	// tickSize = 10^-(leadingZeros+1)
	pow := 6 - (leadingZeros + 1)
	if pow < 0 {
		// tickSize < 1e-6 cannot be represented as an integer fixed6 step.
		return nil, false
	}
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(pow)), nil), true
}

func NewSalt() (*big.Int, error) {
	// Keep salt within signed 64-bit range.
	// The CLOB API expects `salt` as an integer and may store it in a 64-bit column.
	// Use 63 bits to avoid negative interpretation in some backends.
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	// Clear the top bit so the value is < 2^63.
	b[0] &= 0x7F
	return new(big.Int).SetBytes(b), nil
}

type LimitOrderParams struct {
	Funder        common.Address
	Signer        common.Address
	SignatureType SignatureType

	TokenID    *big.Int
	Side       Side
	PriceFixed *big.Int // fixed6 price (0..1e6)
	SizeFixed  *big.Int // fixed6 shares

	Expiration time.Time // optional, default now+365d
	Nonce      *big.Int  // optional, default 0
	FeeRateBps *big.Int  // optional, default 0 (use market rate)
	Salt       *big.Int  // optional, default random
}

func BuildLimitOrder(p LimitOrderParams) (Order, error) {
	if p.TokenID == nil || p.PriceFixed == nil || p.SizeFixed == nil {
		return Order{}, errors.New("TokenID, PriceFixed, SizeFixed are required")
	}
	if p.Funder == (common.Address{}) || p.Signer == (common.Address{}) {
		return Order{}, errors.New("Funder and Signer are required")
	}
	if p.Expiration.IsZero() {
		// For non-GTD orders, the CLOB API expects expiration == 0.
		// Callers can set a real timestamp when using OrderTypeGTD.
		p.Expiration = time.Unix(0, 0)
	}
	if p.Nonce == nil {
		p.Nonce = big.NewInt(0)
	}
	if p.FeeRateBps == nil {
		p.FeeRateBps = big.NewInt(0)
	}
	if p.Salt == nil {
		s, err := NewSalt()
		if err != nil {
			return Order{}, err
		}
		p.Salt = s
	}

	// makerAmount/takerAmount are fixed6.
	q := new(big.Int).Mul(p.PriceFixed, p.SizeFixed)
	q.Quo(q, fixed6)

	var makerAmt, takerAmt *big.Int
	switch p.Side {
	case SideBuy:
		makerAmt = q
		takerAmt = new(big.Int).Set(p.SizeFixed)
	case SideSell:
		makerAmt = new(big.Int).Set(p.SizeFixed)
		takerAmt = q
	default:
		return Order{}, errors.New("invalid side")
	}

	return Order{
		Maker:         p.Funder.Hex(),
		Signer:        p.Signer.Hex(),
		TokenID:       BigIntString{Int: new(big.Int).Set(p.TokenID)},
		MakerAmount:   BigIntString{Int: makerAmt},
		TakerAmount:   BigIntString{Int: takerAmt},
		Side:          p.Side,
		Expiration:    fmt.Sprintf("%d", p.Expiration.UTC().Unix()),
		Signature:     "",
		Metadata:      Bytes32Zero,
		Builder:       Bytes32Zero,
		Salt:          BigIntNumber{Int: new(big.Int).Set(p.Salt)},
		SignatureType: p.SignatureType,
		Timestamp:     fmt.Sprintf("%d", time.Now().UTC().UnixMilli()),
	}, nil
}

type MarketOrderParams struct {
	Funder        common.Address
	Signer        common.Address
	SignatureType SignatureType

	TokenID *big.Int
	Side    Side

	// BUY: AmountFixed = pUSD (fixed6) to spend exactly.
	// SELL: AmountFixed = shares (fixed6) to sell exactly.
	AmountFixed *big.Int

	// WorstPriceFixed is the slippage limit price (fixed6).
	WorstPriceFixed *big.Int

	Salt      *big.Int // optional, default random
	Timestamp string
}

func BuildMarketOrder(p MarketOrderParams) (Order, error) {
	if p.TokenID == nil || p.AmountFixed == nil || p.WorstPriceFixed == nil {
		return Order{}, errors.New("TokenID, AmountFixed, WorstPriceFixed are required")
	}
	if p.WorstPriceFixed.Sign() <= 0 {
		return Order{}, errors.New("WorstPriceFixed must be > 0")
	}
	if p.Funder == (common.Address{}) || p.Signer == (common.Address{}) {
		return Order{}, errors.New("Funder and Signer are required")
	}
	if p.Salt == nil {
		s, err := NewSalt()
		if err != nil {
			return Order{}, err
		}
		p.Salt = s
	}

	var makerAmt, takerAmt *big.Int
	switch p.Side {
	case SideBuy:
		// Spend exactly AmountFixed USDC; require at least Amount/Price shares.
		makerAmt = new(big.Int).Set(p.AmountFixed)
		shares := new(big.Int).Mul(p.AmountFixed, fixed6)
		shares.Quo(shares, p.WorstPriceFixed) // floor
		takerAmt = shares
	case SideSell:
		// Sell exactly AmountFixed shares; require at least Amount*Price USDC.
		makerAmt = new(big.Int).Set(p.AmountFixed)
		usdc := new(big.Int).Mul(p.AmountFixed, p.WorstPriceFixed)
		usdc.Quo(usdc, fixed6)
		takerAmt = usdc
	default:
		return Order{}, errors.New("invalid side")
	}

	return Order{
		Maker:         p.Funder.Hex(),
		Signer:        p.Signer.Hex(),
		TokenID:       BigIntString{Int: new(big.Int).Set(p.TokenID)},
		MakerAmount:   BigIntString{Int: makerAmt},
		TakerAmount:   BigIntString{Int: takerAmt},
		Side:          p.Side,
		Expiration:    "0",
		Signature:     "",
		Metadata:      Bytes32Zero,
		Builder:       Bytes32Zero,
		Salt:          BigIntNumber{Int: new(big.Int).Set(p.Salt)},
		Timestamp:     fmt.Sprintf("%d", time.Now().UTC().UnixMilli()),
		SignatureType: p.SignatureType,
	}, nil
}
