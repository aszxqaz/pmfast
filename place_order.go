package pmfast

import (
	"context"
	"errors"
	"math/big"
	"strings"
	"time"
)

type OrderKind string

const (
	OrderKindLimit  OrderKind = "LIMIT"
	OrderKindMarket OrderKind = "MARKET"
)

type PlaceOrderRequest struct {
	// TokenID is the ERC-1155 token id (asset id). Accepts decimal ("123") or hex ("0xabc").
	TokenID string

	Side Side
	Kind OrderKind

	// TickSize is required for price quantization ("0.01", "0.1", "0.0001", ...).
	TickSize string

	// LIMIT fields.
	Price string // "0.52"
	Size  string // shares, "10"

	// MARKET fields.
	// Preferred: specify Size (shares) and WorstPrice (price cap) to execute as an
	// aggressive FOK/FAK limit order (i.e. "market" with slippage control).
	//
	// Legacy mode: specify Amount + WorstPrice to execute as a spend-exactly order:
	// - BUY: Amount is pUSD (fixed6) to spend (e.g. "100")
	// - SELL: Amount is shares to sell (e.g. "200")
	Amount     string // legacy, "100"
	WorstPrice string // price cap / slippage limit, "0.50"

	// Optional. Defaults:
	// - LIMIT: GTC
	// - MARKET: FOK
	OrderType OrderType

	// Optional advanced fields.
	DeferExec bool

	// Optional v2 fields.
	// Expiration is unix seconds as a string, only meaningful when OrderType=GTD.
	// For non-GTD orders this should be "0" (default).
	Expiration string
	// Builder is a bytes32 builder code for attribution (0x + 64 hex chars).
	// Defaults to all-zero (no attribution).
	Builder string
	// Metadata is reserved for future use (wire field). Defaults to empty.
	Metadata string
}

func (c *Client) PlaceOrder(ctx context.Context, r PlaceOrderRequest) (*SendOrderResponse, error) {
	tokenID, err := parseBigInt(r.TokenID)
	if err != nil {
		return nil, err
	}

	var order Order
	var orderType OrderType
	signerForOrder := c.signer
	if c.sigType == SignatureTypePOLY1271 {
		// For deposit wallets, both maker and signer are the wallet address.
		signerForOrder = c.funder
	}

	switch r.Kind {
	case OrderKindLimit:
		if r.OrderType == "" {
			orderType = OrderTypeGTC
		} else {
			orderType = r.OrderType
		}
		if r.Price == "" || r.Size == "" || r.TickSize == "" {
			return nil, errors.New("limit orders require Price, Size, TickSize")
		}
		priceFixed, err := PriceFixed6FromTick(r.Price, r.TickSize)
		if err != nil {
			return nil, err
		}
		sizeFixed, err := Fixed6FromDecimalFloor(r.Size)
		if err != nil {
			return nil, err
		}
		p := LimitOrderParams{
			Funder:        c.funder,
			Signer:        signerForOrder,
			SignatureType: c.sigType,
			TokenID:       tokenID,
			Side:          r.Side,
			PriceFixed:    priceFixed,
			SizeFixed:     sizeFixed,
		}
		if orderType == OrderTypeGTD {
			if strings.TrimSpace(r.Expiration) == "" {
				return nil, errors.New("GTD orders require Expiration (unix seconds)")
			}
			// Parse as integer seconds; if invalid, BuildLimitOrder will still succeed, but we validate here.
			if _, ok := new(big.Int).SetString(strings.TrimSpace(r.Expiration), 10); !ok {
				return nil, errors.New("invalid Expiration")
			}
			// Store on the wire as unix seconds; not part of v2 signed struct.
			sec, _ := new(big.Int).SetString(strings.TrimSpace(r.Expiration), 10)
			p.Expiration = time.Unix(sec.Int64(), 0)
		}
		order, err = BuildLimitOrder(p)
		if err != nil {
			return nil, err
		}
		// For marketable limit orders (FAK/FOK), apply CLOB precision constraints.
		quantizeMarketableAmounts(orderType, r.Side, &order)

	case OrderKindMarket:
		if r.OrderType == "" {
			orderType = OrderTypeFOK
		} else {
			orderType = r.OrderType
		}

		// New API: shares + price cap (uses aggressive limit order).
		// This avoids the "amount too small => < orderMinSize shares" pitfall and
		// matches most trading UIs: "buy N shares up to price P".
		if r.Size != "" {
			if r.WorstPrice == "" && r.Price != "" {
				// Allow Price to act as the cap for convenience.
				r.WorstPrice = r.Price
			}
			if r.WorstPrice == "" || r.TickSize == "" {
				return nil, errors.New("market-by-shares orders require Size, WorstPrice (or Price), TickSize")
			}
			priceFixed, err := PriceFixed6FromTick(r.WorstPrice, r.TickSize)
			if err != nil {
				return nil, err
			}
			sizeFixed, err := Fixed6FromDecimalFloor(r.Size)
			if err != nil {
				return nil, err
			}
			order, err = BuildLimitOrder(LimitOrderParams{
				Funder:        c.funder,
				Signer:        signerForOrder,
				SignatureType: c.sigType,
				TokenID:       tokenID,
				Side:          r.Side,
				PriceFixed:    priceFixed,
				SizeFixed:     sizeFixed,
			})
			if err != nil {
				return nil, err
			}
			quantizeMarketableAmounts(orderType, r.Side, &order)
			break
		}

		// Legacy API: amount + worstPrice (spend-exactly).
		if r.Amount == "" || r.WorstPrice == "" || r.TickSize == "" {
			return nil, errors.New("market orders require either Size+WorstPrice+TickSize or Amount+WorstPrice+TickSize")
		}
		amountFixed, err := Fixed6FromDecimalFloor(r.Amount)
		if err != nil {
			return nil, err
		}
		worstPriceFixed, err := PriceFixed6FromTick(r.WorstPrice, r.TickSize)
		if err != nil {
			return nil, err
		}

		order, err = BuildMarketOrder(MarketOrderParams{
			Funder:          c.funder,
			Signer:          signerForOrder,
			SignatureType:   c.sigType,
			TokenID:         tokenID,
			Side:            r.Side,
			AmountFixed:     amountFixed,
			WorstPriceFixed: worstPriceFixed,
		})
		if err != nil {
			return nil, err
		}
		quantizeMarketableAmounts(orderType, r.Side, &order)

	default:
		return nil, errors.New("Kind must be LIMIT or MARKET")
	}

	// Apply optional v2 wire fields (not all are signed).
	if strings.TrimSpace(r.Metadata) != "" {
		order.Metadata = r.Metadata
	}
	if strings.TrimSpace(r.Builder) != "" {
		order.Builder = strings.TrimSpace(r.Builder)
	}
	if strings.TrimSpace(r.Expiration) != "" && orderType != OrderTypeGTD {
		// Allow caller to force wire expiration for non-GTD, but default remains "0".
		order.Expiration = strings.TrimSpace(r.Expiration)
	}

	signed, _, err := SignAndAttach(c.pk, c.orderDomain, order)
	if err != nil {
		return nil, err
	}

	return c.postOrder(ctx, SendOrderRequest{
		Order:     signed,
		OrderType: orderType,
		DeferExec: r.DeferExec,
	})
}

func parseBigInt(s string) (*big.Int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("TokenID is required")
	}
	n := new(big.Int)
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		if _, ok := n.SetString(s[2:], 16); !ok {
			return nil, errors.New("invalid hex TokenID")
		}
		return n, nil
	}
	if _, ok := n.SetString(s, 10); !ok {
		return nil, errors.New("invalid decimal TokenID")
	}
	return n, nil
}
