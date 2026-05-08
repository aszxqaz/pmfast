package pmfast

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testPK = "0xdf5cb2842676467e3718dad5abb94c366d68843d58788f6ce8de8a6783065fe8"

func newTestClient(t *testing.T, srvURL string) *Client {
	t.Helper()
	c, err := New(Config{
		Host:          srvURL,
		PrivateKeyHex: testPK,
		SignatureType: SignatureTypeGnosisSafe,
		FunderAddress: "0x14B73B974EB809f842c78d7f10705BbA6dE839EB",
		Creds: APICreds{
			APIKey:     "c4960ecf-ca7f-ad16-7c2c-01d787ad66b5",
			Secret:     "AA==", // valid base64
			Passphrase: "x",
			Owner:      "c4960ecf-ca7f-ad16-7c2c-01d787ad66b5",
		},
	})
	if err != nil {
		t.Fatalf("New() err=%v", err)
	}
	return c
}

func TestPostOrderPayload_ShapeAndTypes(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/order" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		b, _ := io.ReadAll(r.Body)
		gotBody = b
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"orderID":"0x1","status":"live"}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err := c.PlaceOrder(ctx, PlaceOrderRequest{
		TokenID:    "97214266032290630057375409672646376317695029486957697140231444496084998262984",
		Side:       SideBuy,
		Kind:       OrderKindMarket,
		TickSize:   "0.001",
		Size:       "5",
		WorstPrice: "0.789",
		OrderType:  OrderTypeFOK,
	})
	if err != nil {
		t.Fatalf("PlaceOrder err=%v", err)
	}

	if len(gotBody) == 0 {
		t.Fatal("expected request body")
	}

	// Decode with UseNumber so we can assert salt is integer-like.
	var payload map[string]any
	dec := json.NewDecoder(strings.NewReader(string(gotBody)))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		t.Fatalf("decode payload: %v\nbody=%s", err, string(gotBody))
	}

	order := payload["order"].(map[string]any)

	// side must be BUY/SELL
	if order["side"] != "BUY" {
		t.Fatalf("side=%v", order["side"])
	}
	// signatureType must be numeric 2
	if n, ok := order["signatureType"].(json.Number); ok {
		i, _ := n.Int64()
		if i != 2 {
			t.Fatalf("signatureType=%v", order["signatureType"])
		}
	} else if v, ok := order["signatureType"].(float64); ok {
		if int64(v) != 2 {
			t.Fatalf("signatureType=%v", order["signatureType"])
		}
	} else {
		t.Fatalf("signatureType type=%T val=%v", order["signatureType"], order["signatureType"])
	}

	// tokenId/makerAmount/takerAmount are strings
	for _, k := range []string{"tokenId", "makerAmount", "takerAmount", "expiration", "timestamp", "metadata", "builder"} {
		if _, ok := order[k].(string); !ok {
			t.Fatalf("%s type=%T val=%v", k, order[k], order[k])
		}
	}

	// expiration defaults to "0" (non-GTD)
	if order["expiration"].(string) != "0" {
		t.Fatalf("expiration=%v", order["expiration"])
	}

	// metadata/builder default to bytes32 zero in v2
	if order["metadata"].(string) == "" || order["builder"].(string) == "" {
		t.Fatalf("expected metadata and builder to be non-empty bytes32 strings")
	}
	// timestamp must be a unix milliseconds string (non-empty and numeric-ish)
	if ts := order["timestamp"].(string); ts == "" || len(ts) < 10 {
		t.Fatalf("timestamp=%q", ts)
	}

	// salt is a JSON number and fits int64 (we generate 63-bit)
	switch v := order["salt"].(type) {
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			t.Fatalf("salt not int64: %v", err)
		}
		if i <= 0 {
			t.Fatalf("salt=%d", i)
		}
	default:
		t.Fatalf("salt type=%T val=%v", order["salt"], order["salt"])
	}

	// For FOK BUY marketable orders, makerAmount (USDC) must be 2dp => fixed6 multiple of 10000.
	ma := order["makerAmount"].(string)
	if !strings.HasSuffix(ma, "0000") {
		t.Fatalf("makerAmount expected suffix 0000, got %s", ma)
	}
	ta := order["takerAmount"].(string)
	if !strings.HasSuffix(ta, "00") {
		t.Fatalf("takerAmount expected suffix 00, got %s", ta)
	}
}

func TestFixed6FromDecimalFloor(t *testing.T) {
	x, err := Fixed6FromDecimalFloor("1.23456789")
	if err != nil {
		t.Fatal(err)
	}
	if x.String() != "1234567" { // floor(1.23456789*1e6)
		t.Fatalf("got %s", x.String())
	}
}

func TestPriceFixed6FromTick_CachesTick(t *testing.T) {
	a, err := PriceFixed6FromTick("0.523", "0.01")
	if err != nil {
		t.Fatal(err)
	}
	b, err := PriceFixed6FromTick("0.523", "0.01")
	if err != nil {
		t.Fatal(err)
	}
	if a.Cmp(b) != 0 || a.String() != "520000" {
		t.Fatalf("a=%s b=%s", a.String(), b.String())
	}
}

func TestPriceFixed6FromTick_PowerOfTenFastPathMatchesRat(t *testing.T) {
	ref := func(price, tick string) (*big.Int, error) {
		p, ok := new(big.Rat).SetString(price)
		if !ok {
			return nil, errors.New("invalid price")
		}
		tr, ok := new(big.Rat).SetString(tick)
		if !ok || tr.Sign() <= 0 {
			return nil, errors.New("invalid tickSize")
		}
		steps := new(big.Rat).Quo(p, tr)
		n := new(big.Int).Quo(steps.Num(), steps.Denom())
		snapped := new(big.Rat).Mul(new(big.Rat).SetInt(n), tr)
		snapped.Mul(snapped, new(big.Rat).SetInt(fixed6))
		return new(big.Int).Quo(snapped.Num(), snapped.Denom()), nil
	}

	cases := [][2]string{
		{"0.523", "0.01"},
		{"0.50009", "0.0001"},
		{"0.9999999", "0.1"},
		{"1.23456789", "0.001"},
		{"12.345678", "1"},
		{"12.345678", "10"},
		{"0.523", "0.0100"},
	}
	for _, c := range cases {
		got, err := PriceFixed6FromTick(c[0], c[1])
		if err != nil {
			t.Fatalf("PriceFixed6FromTick(%q,%q) err=%v", c[0], c[1], err)
		}
		want, err := ref(c[0], c[1])
		if err != nil {
			t.Fatalf("ref(%q,%q) err=%v", c[0], c[1], err)
		}
		if got.Cmp(want) != 0 {
			t.Fatalf("mismatch price=%q tick=%q got=%s want=%s", c[0], c[1], got.String(), want.String())
		}
	}
}

func TestCancelOrder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != "/order/test-order-id" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"orderID":"test-order-id"}`))
	}))
	defer srv.Close()

	c := newTestClient(t, srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	resp, err := c.CancelOrder(ctx, "test-order-id")
	if err != nil {
		t.Fatalf("CancelOrder err=%v", err)
	}
	if !resp.Success {
		t.Fatalf("expected success=true, got %v", resp.Success)
	}
	if resp.OrderID != "test-order-id" {
		t.Fatalf("expected orderID=test-order-id, got %s", resp.OrderID)
	}
}
