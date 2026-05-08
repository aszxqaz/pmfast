package pmfast

import (
	"encoding/json"
	"errors"
	"math/big"
	"strconv"
	"strings"
)

// BigIntString marshals big integers as JSON strings (e.g. "123").
// Polymarket CLOB order payload expects these fields as strings.
type BigIntString struct{ Int *big.Int }

func (b BigIntString) MarshalJSON() ([]byte, error) {
	if b.Int == nil {
		return []byte("null"), nil
	}
	// Decimal string wrapped in quotes.
	s := b.Int.String()
	out := make([]byte, 0, len(s)+2)
	out = append(out, '"')
	out = append(out, s...)
	out = append(out, '"')
	return out, nil
}

// BigIntNumber marshals big integers as JSON numbers (e.g. 123).
// The CLOB OpenAPI schema expects `salt` as an integer.
type BigIntNumber struct{ Int *big.Int }

func (b BigIntNumber) MarshalJSON() ([]byte, error) {
	if b.Int == nil {
		return []byte("null"), nil
	}
	return []byte(b.Int.String()), nil
}

type SignatureType uint8

const (
	SignatureTypeEOA        SignatureType = 0
	SignatureTypePolyProxy  SignatureType = 1
	SignatureTypeGnosisSafe SignatureType = 2
	SignatureTypePOLY1271   SignatureType = 3
)

func (s *SignatureType) UnmarshalJSON(b []byte) error {
	// Accept either a JSON number (0) or a string ("0", "0/int", "EOA", ...).
	var n uint64
	if err := json.Unmarshal(b, &n); err == nil {
		*s = SignatureType(n)
		return nil
	}
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	return s.unmarshalFromString(str)
}

func (s *SignatureType) UnmarshalText(text []byte) error {
	return s.unmarshalFromString(string(text))
}

func (s *SignatureType) unmarshalFromString(str string) error {
	v := strings.TrimSpace(str)
	if v == "" {
		*s = 0
		return nil
	}
	// Some config generators annotate with a suffix like "0/int".
	if i := strings.IndexByte(v, '/'); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}

	switch strings.ToUpper(v) {
	case "0", "EOA":
		*s = SignatureTypeEOA
		return nil
	case "1", "POLY_PROXY", "PROXY":
		*s = SignatureTypePolyProxy
		return nil
	case "2", "GNOSIS_SAFE", "SAFE":
		*s = SignatureTypeGnosisSafe
		return nil
	case "3", "POLY_1271", "POLY1271", "DEPOSIT_WALLET":
		*s = SignatureTypePOLY1271
		return nil
	}

	// Fallback: parse integer-like strings.
	n, err := strconv.ParseUint(v, 10, 8)
	if err != nil {
		return errors.New("invalid SignatureType")
	}
	*s = SignatureType(n)
	return nil
}

const Bytes32Zero = "0x0000000000000000000000000000000000000000000000000000000000000000"

type Side uint8

const (
	SideBuy  Side = 0
	SideSell Side = 1
)

func (s Side) MarshalJSON() ([]byte, error) {
	switch s {
	case SideBuy:
		return []byte(`"BUY"`), nil
	case SideSell:
		return []byte(`"SELL"`), nil
	default:
		return nil, errors.New("invalid Side")
	}
}

type OrderType string

const (
	OrderTypeGTC OrderType = "GTC"
	OrderTypeFOK OrderType = "FOK"
	OrderTypeGTD OrderType = "GTD"
	OrderTypeFAK OrderType = "FAK"
)

type Order struct {
	Maker       string       `json:"maker"`
	Signer      string       `json:"signer"`
	TokenID     BigIntString `json:"tokenId"`
	MakerAmount BigIntString `json:"makerAmount"`
	TakerAmount BigIntString `json:"takerAmount"`
	Side        Side         `json:"side"`
	// Expiration is a unix timestamp (seconds) as a string.
	// In CLOB v2 it remains in the wire body (for GTD handling) but is not part of the
	// EIP-712 signed Order struct.
	Expiration    string        `json:"expiration"`
	Signature     string        `json:"signature"`
	Salt          BigIntNumber  `json:"salt"`
	SignatureType SignatureType `json:"signatureType"`
	// Timestamp is a unix timestamp (milliseconds) as a string. It participates in
	// the CLOB v2 EIP-712 signed order struct and is used for order uniqueness.
	Timestamp string `json:"timestamp"`
	// Metadata is reserved for future use (wire field). The signed struct uses bytes32.
	// For v2 compatibility, default to empty string.
	Metadata string `json:"metadata"`
	// Builder is an integrator attribution code (bytes32, 0x + 64 hex chars) or empty.
	Builder string `json:"builder"`
}

type SendOrderRequest struct {
	Order     Order     `json:"order"`
	Owner     string    `json:"owner"`
	OrderType OrderType `json:"orderType,omitempty"`
	DeferExec bool      `json:"deferExec,omitempty"`
}

type SendOrderResponse struct {
	Success            bool     `json:"success"`
	OrderID            string   `json:"orderID"`
	Status             string   `json:"status"`
	MakingAmount       string   `json:"makingAmount,omitempty"`
	TakingAmount       string   `json:"takingAmount,omitempty"`
	TransactionsHashes []string `json:"transactionsHashes,omitempty"`
	TradeIDs           []string `json:"tradeIDs,omitempty"`
	ErrorMsg           string   `json:"errorMsg,omitempty"`
}

type CancelOrderResponse struct {
	Success  bool   `json:"success"`
	OrderID  string `json:"orderID"`
	ErrorMsg string `json:"errorMsg,omitempty"`
}

type ErrorResponse struct {
	Error string `json:"error"`
}

type AssetType string

const (
	AssetTypeCollateral  AssetType = "COLLATERAL"
	AssetTypeConditional AssetType = "CONDITIONAL"
)

// BalanceAllowanceResponse is returned by GET /balance-allowance.
// Values are strings of fixed-math integers (typically 6 decimals).
type BalanceAllowanceResponse struct {
	Balance    string            `json:"balance"`
	Allowances map[string]string `json:"allowances"`
}
