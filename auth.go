package pmfast

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
)

const (
	clobAuthDomainName    = "ClobAuthDomain"
	clobAuthDomainVersion = "1"
	clobAuthMessage       = "This message attests that I control the given wallet"
)

type L1Config struct {
	Host          string
	HTTPClient    *http.Client
	ChainID       *big.Int // defaults to 137
	PrivateKeyHex string
}

// GetServerTime returns the CLOB server timestamp (unix seconds).
func GetServerTime(ctx context.Context, host string, httpClient *http.Client) (int64, error) {
	if host == "" {
		host = "https://clob.polymarket.com"
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 20 * time.Second}
	}
	u, err := url.Parse(host)
	if err != nil {
		return 0, err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/time"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var er ErrorResponse
		_ = json.Unmarshal(b, &er)
		if er.Error != "" {
			return 0, fmt.Errorf("time error (%d): %s", resp.StatusCode, er.Error)
		}
		return 0, fmt.Errorf("time error (%d): %s", resp.StatusCode, string(b))
	}
	var ts int64
	if err := json.Unmarshal(b, &ts); err != nil {
		return 0, err
	}
	return ts, nil
}

func CreateAPICreds(ctx context.Context, cfg L1Config, nonce uint64) (APICreds, error) {
	return createOrDerive(ctx, cfg, nonce, true)
}

func DeriveAPICreds(ctx context.Context, cfg L1Config, nonce uint64) (APICreds, error) {
	return createOrDerive(ctx, cfg, nonce, false)
}

// CreateOrDeriveAPICreds attempts derive first, then creates if not found.
func CreateOrDeriveAPICreds(ctx context.Context, cfg L1Config, nonce uint64) (APICreds, error) {
	creds, err := DeriveAPICreds(ctx, cfg, nonce)
	if err == nil {
		return creds, nil
	}
	return CreateAPICreds(ctx, cfg, nonce)
}

func createOrDerive(ctx context.Context, cfg L1Config, nonce uint64, create bool) (APICreds, error) {
	if cfg.Host == "" {
		cfg.Host = "https://clob.polymarket.com"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	if cfg.ChainID == nil {
		cfg.ChainID = big.NewInt(137)
	}
	if cfg.PrivateKeyHex == "" {
		return APICreds{}, errors.New("PrivateKeyHex is required")
	}

	pk, err := PrivateKeyFromHex(cfg.PrivateKeyHex)
	if err != nil {
		return APICreds{}, err
	}
	addr := AddressFromPrivateKey(pk).Hex()

	ts, err := GetServerTime(ctx, cfg.Host, cfg.HTTPClient)
	if err != nil {
		return APICreds{}, err
	}
	sig, err := signClobAuth(pk, cfg.ChainID, ts, nonce)
	if err != nil {
		return APICreds{}, err
	}

	base, err := url.Parse(cfg.Host)
	if err != nil {
		return APICreds{}, err
	}
	base.Path = strings.TrimRight(base.Path, "/")

	path := "/auth/derive-api-key"
	method := http.MethodGet
	if create {
		path = "/auth/api-key"
		method = http.MethodPost
	}

	req, err := http.NewRequestWithContext(ctx, method, base.String()+path, bytes.NewReader(nil))
	if err != nil {
		return APICreds{}, err
	}

	req.Header.Set("POLY_ADDRESS", addr)
	req.Header.Set("POLY_TIMESTAMP", strconv.FormatInt(ts, 10))
	req.Header.Set("POLY_NONCE", strconv.FormatUint(nonce, 10))
	req.Header.Set("POLY_SIGNATURE", sig)

	resp, err := cfg.HTTPClient.Do(req)
	if err != nil {
		return APICreds{}, err
	}
	defer resp.Body.Close()

	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var er ErrorResponse
		_ = json.Unmarshal(b, &er)
		if er.Error != "" {
			return APICreds{}, fmt.Errorf("auth error (%d): %s", resp.StatusCode, er.Error)
		}
		return APICreds{}, fmt.Errorf("auth error (%d): %s", resp.StatusCode, string(b))
	}

	var out struct {
		APIKey     string `json:"apiKey"`
		Secret     string `json:"secret"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return APICreds{}, err
	}
	if out.APIKey == "" || out.Secret == "" || out.Passphrase == "" {
		return APICreds{}, errors.New("unexpected api key response")
	}
	return APICreds{
		APIKey:     out.APIKey,
		Secret:     out.Secret,
		Passphrase: out.Passphrase,
		Owner:      out.APIKey,
	}, nil
}

func signClobAuth(pk *ecdsa.PrivateKey, chainID *big.Int, timestamp int64, nonce uint64) (string, error) {
	td := apitypes.TypedData{
		Types: apitypes.Types{
			"EIP712Domain": []apitypes.Type{
				{Name: "name", Type: "string"},
				{Name: "version", Type: "string"},
				{Name: "chainId", Type: "uint256"},
			},
			"ClobAuth": []apitypes.Type{
				{Name: "address", Type: "address"},
				{Name: "timestamp", Type: "string"},
				{Name: "nonce", Type: "uint256"},
				{Name: "message", Type: "string"},
			},
		},
		PrimaryType: "ClobAuth",
		Domain: apitypes.TypedDataDomain{
			Name:    clobAuthDomainName,
			Version: clobAuthDomainVersion,
			ChainId: math.NewHexOrDecimal256(chainID.Int64()),
		},
		Message: apitypes.TypedDataMessage{
			"address":   AddressFromPrivateKey(pk).Hex(),
			"timestamp": strconv.FormatInt(timestamp, 10),
			"nonce":     strconv.FormatUint(nonce, 10),
			"message":   clobAuthMessage,
		},
	}

	raw, _, err := apitypes.TypedDataAndHash(td)
	if err != nil {
		return "", err
	}
	sig, err := crypto.Sign(raw, pk)
	if err != nil {
		return "", err
	}
	sig[64] += 27
	return "0x" + hex.EncodeToString(sig), nil
}
