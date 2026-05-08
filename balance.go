package pmfast

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

type GetBalanceAllowanceParams struct {
	AssetType      AssetType
	TokenID        string         // optional; defaults to "-1" for collateral
	SignatureType  *SignatureType // optional; defaults server-side to 0
	RequestTimeout time.Duration  // optional; overrides client timeout for this call
}

func (c *Client) GetBalanceAllowance(ctx context.Context, p GetBalanceAllowanceParams) (*BalanceAllowanceResponse, error) {
	if p.AssetType == "" {
		p.AssetType = AssetTypeCollateral
	}
	if p.SignatureType == nil {
		st := c.sigType
		p.SignatureType = &st
	}
	if p.AssetType == AssetTypeCollateral && p.TokenID == "" {
		p.TokenID = "-1"
	}

	u, err := url.Parse(c.host + "/balance-allowance")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("asset_type", string(p.AssetType))
	if p.TokenID != "" {
		q.Set("token_id", p.TokenID)
	}
	if p.SignatureType != nil {
		q.Set("signature_type", strconv.FormatUint(uint64(*p.SignatureType), 10))
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}

	ts := strconv.FormatInt(time.Now().Unix(), 10)
	// Polymarket reference clients sign ONLY the path (no query string) for GET requests.
	sig, err := buildHMACSignature(c.creds.Secret, ts, http.MethodGet, "/balance-allowance", nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("POLY_TIMESTAMP", ts)
	req.Header.Set("POLY_API_KEY", c.creds.APIKey)
	req.Header.Set("POLY_PASSPHRASE", c.creds.Passphrase)
	req.Header.Set("POLY_ADDRESS", c.signerAddr)
	req.Header.Set("POLY_SIGNATURE", sig)

	hc := c.httpClient
	if p.RequestTimeout > 0 {
		hc = &http.Client{Timeout: p.RequestTimeout}
	}

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var er ErrorResponse
		_ = json.Unmarshal(b, &er)
		if er.Error != "" {
			return nil, fmt.Errorf("clob error (%d): %s", resp.StatusCode, er.Error)
		}
		return nil, fmt.Errorf("clob error (%d): %s", resp.StatusCode, string(b))
	}

	var out BalanceAllowanceResponse
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
