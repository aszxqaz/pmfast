package pmfast

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"log/slog"

	"github.com/ethereum/go-ethereum/common"
)

type APICreds struct {
	APIKey     string
	Secret     string // base64-url encoded (as returned by Polymarket)
	Passphrase string
	Owner      string // UUID; if empty, defaults to APIKey
}

type Config struct {
	Host       string
	HTTPClient *http.Client
	Logger     *slog.Logger
	// LogOrderPayload controls debug logging of the full /order JSON payload
	// (with signature redacted). Disabled by default to avoid extra allocations.
	LogOrderPayload bool

	// PrivateKeyHex is the EOA private key used to sign orders (EIP-712) and is the POLY_ADDRESS header by default.
	PrivateKeyHex string

	// SignatureType is Polymarket signature type:
	// 0=EOA, 1=POLY_PROXY, 2=GNOSIS_SAFE, 3=POLY_1271 (deposit wallet).
	SignatureType SignatureType

	// FunderAddress is the address that holds funds:
	// - SignatureTypeEOA/PolyProxy: defaults to signer address if empty
	// - SignatureTypeGnosisSafe: MUST be the Safe address
	// - SignatureTypePOLY1271: MUST be the deposit wallet address
	FunderAddress string

	// NegRisk selects the Neg Risk Exchange verifying contract.
	NegRisk bool

	// ChainID defaults to 137 (Polygon mainnet).
	ChainID *big.Int

	// Optional override for POLY_ADDRESS header (defaults to signer derived from PrivateKeyHex).
	SignerAddress string

	Creds APICreds
}

type Client struct {
	host        string
	httpClient  *http.Client
	logger      *slog.Logger
	logPayload  bool
	signerAddr  string
	signer      common.Address
	funder      common.Address
	sigType     SignatureType
	negRisk     bool
	chainID     *big.Int
	orderDomain OrderDomain
	pk          *ecdsa.PrivateKey
	creds       APICreds
}

func New(cfg Config) (*Client, error) {
	if cfg.Host == "" {
		cfg.Host = "https://clob.polymarket.com"
	}
	if cfg.HTTPClient == nil {
		// Provide a tuned default transport for better keep-alive reuse under load.
		cfg.HTTPClient = &http.Client{
			Timeout: 20 * time.Second,
			Transport: &http.Transport{
				Proxy: http.ProxyFromEnvironment,
				DialContext: (&net.Dialer{
					Timeout:   5 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
				ForceAttemptHTTP2:   true,
				MaxIdleConns:        256,
				MaxIdleConnsPerHost: 64,
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: 5 * time.Second,
				// ExpectContinueTimeout: 1 * time.Second,
				ExpectContinueTimeout: 0,
			},
		}
		// cfg.HTTPClient = netclient.New()
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.PrivateKeyHex == "" {
		return nil, errors.New("PrivateKeyHex is required")
	}
	if cfg.Creds.APIKey == "" || cfg.Creds.Secret == "" || cfg.Creds.Passphrase == "" {
		return nil, errors.New("Creds (APIKey, Secret, Passphrase) are required")
	}

	if cfg.ChainID == nil {
		cfg.ChainID = big.NewInt(137)
	}

	if cfg.Creds.Owner == "" {
		cfg.Creds.Owner = cfg.Creds.APIKey
	}

	pk, err := PrivateKeyFromHex(cfg.PrivateKeyHex)
	if err != nil {
		return nil, err
	}
	signer := AddressFromPrivateKey(pk)

	signerAddr := cfg.SignerAddress
	if signerAddr == "" {
		signerAddr = signer.Hex()
	}

	var funder common.Address
	if cfg.FunderAddress != "" {
		if !common.IsHexAddress(cfg.FunderAddress) {
			return nil, errors.New("FunderAddress must be a hex address")
		}
		funder = common.HexToAddress(cfg.FunderAddress)
	} else {
		if cfg.SignatureType == SignatureTypeGnosisSafe || cfg.SignatureType == SignatureTypePOLY1271 {
			return nil, errors.New("FunderAddress is required for this SignatureType")
		}
		funder = signer
	}

	u, err := url.Parse(cfg.Host)
	if err != nil {
		return nil, err
	}
	u.Path = strings.TrimRight(u.Path, "/")

	verifying := common.HexToAddress(CTFExchangeAddress)
	if cfg.NegRisk {
		verifying = common.HexToAddress(NegRiskCTFExchangeAddress)
	}

	return &Client{
		host:       u.String(),
		httpClient: cfg.HTTPClient,
		logger:     cfg.Logger,
		logPayload: cfg.LogOrderPayload,
		signerAddr: signerAddr,
		signer:     signer,
		funder:     funder,
		sigType:    cfg.SignatureType,
		negRisk:    cfg.NegRisk,
		chainID:    new(big.Int).Set(cfg.ChainID),
		orderDomain: OrderDomain{
			Name:              DefaultOrderDomainName,
			Version:           DefaultOrderDomainVersion,
			ChainID:           new(big.Int).Set(cfg.ChainID),
			VerifyingContract: verifying,
		},
		pk:    pk,
		creds: cfg.Creds,
	}, nil
}

func (c *Client) WarmUp() error {
	req, _ := http.NewRequest("GET", "https://clob.polymarket.com", nil)
	_, err := c.httpClient.Do(req)
	return err
}

func (c *Client) postOrder(ctx context.Context, req SendOrderRequest) (*SendOrderResponse, error) {
	req.Owner = c.creds.Owner
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if c.logPayload && c.logger != nil {
		// Redact signature without JSON roundtripping (which can change number formatting).
		redacted := req
		redacted.Order.Signature = "<redacted>"
		if b, e := json.Marshal(redacted); e == nil {
			c.logger.Debug("pmfast POST /order payload", "json", string(b))
		} else {
			c.logger.Debug("pmfast POST /order payload", "json", string(body))
		}
	}

	path := "/order"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.host+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig, err := buildHMACSignature(c.creds.Secret, ts, http.MethodPost, path, body)
	if err != nil {
		return nil, err
	}

	httpReq.Header.Set("POLY_TIMESTAMP", ts)
	httpReq.Header.Set("POLY_API_KEY", c.creds.APIKey)
	httpReq.Header.Set("POLY_PASSPHRASE", c.creds.Passphrase)
	httpReq.Header.Set("POLY_ADDRESS", c.signerAddr)
	httpReq.Header.Set("POLY_SIGNATURE", sig)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Read error bodies for diagnostics, but cap to avoid unbounded memory usage.
		const maxErrBody = 1 << 20 // 1 MiB
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody))
		var er ErrorResponse
		_ = json.Unmarshal(b, &er)
		if er.Error != "" {
			return nil, fmt.Errorf("clob error (%d): %s", resp.StatusCode, er.Error)
		}
		return nil, fmt.Errorf("clob error (%d): %s", resp.StatusCode, string(b))
	}

	var out SendOrderResponse
	dec := json.NewDecoder(resp.Body)
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if !out.Success && out.ErrorMsg != "" {
		return &out, fmt.Errorf("order rejected: %s", out.ErrorMsg)
	}
	return &out, nil
}

func (c *Client) CancelOrder(ctx context.Context, orderID string) (*CancelOrderResponse, error) {
	path := "/order/" + orderID
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.host+path, nil)
	if err != nil {
		return nil, err
	}

	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig, err := buildHMACSignature(c.creds.Secret, ts, http.MethodDelete, path, nil)
	if err != nil {
		return nil, err
	}

	httpReq.Header.Set("POLY_TIMESTAMP", ts)
	httpReq.Header.Set("POLY_API_KEY", c.creds.APIKey)
	httpReq.Header.Set("POLY_PASSPHRASE", c.creds.Passphrase)
	httpReq.Header.Set("POLY_ADDRESS", c.signerAddr)
	httpReq.Header.Set("POLY_SIGNATURE", sig)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Read error bodies for diagnostics, but cap to avoid unbounded memory usage.
		const maxErrBody = 1 << 20 // 1 MiB
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrBody))
		var er ErrorResponse
		_ = json.Unmarshal(b, &er)
		if er.Error != "" {
			return nil, fmt.Errorf("clob error (%d): %s", resp.StatusCode, er.Error)
		}
		return nil, fmt.Errorf("clob error (%d): %s", resp.StatusCode, string(b))
	}

	var out CancelOrderResponse
	dec := json.NewDecoder(resp.Body)
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if !out.Success && out.ErrorMsg != "" {
		return &out, fmt.Errorf("cancel rejected: %s", out.ErrorMsg)
	}
	return &out, nil
}
