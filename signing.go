package pmfast

import (
	"crypto/ecdsa"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
)

const (
	DefaultOrderDomainName    = "Polymarket CTF Exchange"
	DefaultOrderDomainVersion = "2"
)

var (
	eip712DomainTypeHash = crypto.Keccak256Hash([]byte("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"))
	orderTypeHash        = crypto.Keccak256Hash([]byte("Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)"))
)

type OrderDomain struct {
	Name              string
	Version           string
	ChainID           *big.Int
	VerifyingContract common.Address
}

func leftPad32(b []byte) [32]byte {
	var out [32]byte
	if len(b) >= 32 {
		copy(out[:], b[len(b)-32:])
		return out
	}
	copy(out[32-len(b):], b)
	return out
}

func uint256Word(x *big.Int) [32]byte {
	if x == nil {
		return [32]byte{}
	}
	return leftPad32(x.Bytes())
}

func uint8Word(x uint8) [32]byte {
	var out [32]byte
	out[31] = byte(x)
	return out
}

func addressWord(a common.Address) [32]byte {
	var out [32]byte
	copy(out[12:], a.Bytes())
	return out
}

func domainSeparator(domain OrderDomain) (common.Hash, error) {
	if domain.Name == "" {
		domain.Name = DefaultOrderDomainName
	}
	if domain.Version == "" {
		domain.Version = DefaultOrderDomainVersion
	}
	if domain.ChainID == nil {
		return common.Hash{}, errors.New("domain ChainID is required")
	}

	nameHash := crypto.Keccak256Hash([]byte(domain.Name))
	versionHash := crypto.Keccak256Hash([]byte(domain.Version))
	chainID := uint256Word(domain.ChainID)
	verifying := addressWord(domain.VerifyingContract)

	b := make([]byte, 0, 32*5)
	b = append(b, eip712DomainTypeHash.Bytes()...)
	b = append(b, nameHash.Bytes()...)
	b = append(b, versionHash.Bytes()...)
	b = append(b, chainID[:]...)
	b = append(b, verifying[:]...)
	return crypto.Keccak256Hash(b), nil
}

func orderStructHash(o Order) (common.Hash, error) {
	// Addresses come in as hex strings in the Order payload.
	// Validate formatting to avoid silently signing something unintended.
	if !common.IsHexAddress(o.Maker) || !common.IsHexAddress(o.Signer) {
		return common.Hash{}, errors.New("invalid maker/signer/taker address")
	}
	maker := common.HexToAddress(o.Maker)
	signer := common.HexToAddress(o.Signer)

	tsStr := strings.TrimSpace(o.Timestamp)
	if tsStr == "" {
		tsStr = "0"
	}
	tsBig, ok := new(big.Int).SetString(tsStr, 10)
	if !ok {
		return common.Hash{}, errors.New("invalid timestamp")
	}

	salt := uint256Word(o.Salt.Int)
	tokenID := uint256Word(o.TokenID.Int)
	makerAmt := uint256Word(o.MakerAmount.Int)
	takerAmt := uint256Word(o.TakerAmount.Int)
	side := uint8Word(uint8(o.Side))
	sigType := uint8Word(uint8(o.SignatureType))
	makerWord := addressWord(maker)
	signerWord := addressWord(signer)
	timestampWord := uint256Word(tsBig)
	metadata, err := bytes32FromHexOrZero(o.Metadata)
	if err != nil {
		return common.Hash{}, err
	}
	builder, err := bytes32FromHexOrZero(o.Builder)
	if err != nil {
		return common.Hash{}, err
	}

	b := make([]byte, 0, 32*13)
	b = append(b, orderTypeHash.Bytes()...)
	b = append(b, salt[:]...)
	b = append(b, makerWord[:]...)
	b = append(b, signerWord[:]...)
	b = append(b, tokenID[:]...)
	b = append(b, makerAmt[:]...)
	b = append(b, takerAmt[:]...)
	b = append(b, side[:]...)
	b = append(b, sigType[:]...)
	b = append(b, timestampWord[:]...)
	b = append(b, metadata[:]...)
	b = append(b, builder[:]...)

	return crypto.Keccak256Hash(b), nil
}

func bytes32FromHexOrZero(s string) ([32]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return [32]byte{}, nil
	}
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		s = s[2:]
	}
	if len(s) != 64 {
		return [32]byte{}, errors.New("expected 32-byte hex (0x + 64 chars)")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return [32]byte{}, err
	}
	var out [32]byte
	copy(out[:], b)
	return out, nil
}

func eip712SignHashAndPreimage(domain OrderDomain, o Order) (common.Hash, string, error) {
	ds, err := domainSeparator(domain)
	if err != nil {
		return common.Hash{}, "", err
	}
	oh, err := orderStructHash(o)
	if err != nil {
		return common.Hash{}, "", err
	}
	// EIP-712: keccak256(0x1901 || domainSeparator || structHash)
	b := make([]byte, 0, 2+32+32)
	b = append(b, 0x19, 0x01)
	b = append(b, ds.Bytes()...)
	b = append(b, oh.Bytes()...)
	return crypto.Keccak256Hash(b), string(b), nil
}

func PrivateKeyFromHex(pkHex string) (*ecdsa.PrivateKey, error) {
	s := strings.TrimPrefix(strings.TrimSpace(pkHex), "0x")
	if len(s) != 64 {
		return nil, errors.New("private key must be 32 bytes hex")
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return crypto.ToECDSA(b)
}

func AddressFromPrivateKey(pk *ecdsa.PrivateKey) common.Address {
	return crypto.PubkeyToAddress(pk.PublicKey)
}

func SignOrderEIP712(pk *ecdsa.PrivateKey, domain OrderDomain, o Order) (sigHex string, digestHex string, err error) {
	signHash, preimage, err := eip712SignHashAndPreimage(domain, o)
	if err != nil {
		return "", "", err
	}

	sig, err := crypto.Sign(signHash.Bytes(), pk)
	if err != nil {
		return "", "", err
	}
	sig[64] += 27

	// Preserve the old go-ethereum `apitypes.TypedDataAndHash` behavior: the second
	// return value is the raw preimage (`0x1901 || domainSeparator || structHash`)
	// represented as a string.
	return "0x" + hex.EncodeToString(sig), preimage, nil
}

// poly1271InnerTypedDataHash computes the digest that must be signed for the
// POLY_1271 signature wrapper.
func poly1271InnerTypedDataHash(domain OrderDomain, o Order) ([]byte, error) {
	if domain.Name == "" {
		domain.Name = DefaultOrderDomainName
	}
	if domain.Version == "" {
		domain.Version = DefaultOrderDomainVersion
	}
	// Convert Order fields to the types expected by TypedData (notably side as 0/1).
	side := 0
	switch o.Side {
	case SideBuy:
		side = 0
	case SideSell:
		side = 1
	default:
		return nil, errors.New("invalid side")
	}

	// TypedData expects bytes32 values as 0x-prefixed hex strings.
	meta := o.Metadata
	if strings.TrimSpace(meta) == "" {
		meta = Bytes32Zero
	}
	bld := o.Builder
	if strings.TrimSpace(bld) == "" {
		bld = Bytes32Zero
	}

	chainID := domain.ChainID
	if chainID == nil {
		return nil, errors.New("domain ChainID is required")
	}

	td := apitypes.TypedData{
		Types: apitypes.Types{
			"EIP712Domain": []apitypes.Type{
				{Name: "name", Type: "string"},
				{Name: "version", Type: "string"},
				{Name: "chainId", Type: "uint256"},
				{Name: "verifyingContract", Type: "address"},
			},
			"Order": []apitypes.Type{
				{Name: "salt", Type: "uint256"},
				{Name: "maker", Type: "address"},
				{Name: "signer", Type: "address"},
				{Name: "tokenId", Type: "uint256"},
				{Name: "makerAmount", Type: "uint256"},
				{Name: "takerAmount", Type: "uint256"},
				{Name: "side", Type: "uint8"},
				{Name: "signatureType", Type: "uint8"},
				{Name: "timestamp", Type: "uint256"},
				{Name: "metadata", Type: "bytes32"},
				{Name: "builder", Type: "bytes32"},
			},
			"TypedDataSign": []apitypes.Type{
				{Name: "contents", Type: "Order"},
				{Name: "name", Type: "string"},
				{Name: "version", Type: "string"},
				{Name: "chainId", Type: "uint256"},
				{Name: "verifyingContract", Type: "address"},
				{Name: "salt", Type: "bytes32"},
			},
		},
		PrimaryType: "TypedDataSign",
		Domain: apitypes.TypedDataDomain{
			Name:              domain.Name,
			Version:           domain.Version,
			ChainId:           math.NewHexOrDecimal256(chainID.Int64()),
			VerifyingContract: domain.VerifyingContract.Hex(),
		},
		Message: apitypes.TypedDataMessage{
			"contents": apitypes.TypedDataMessage{
				"salt":          o.Salt.Int.String(),
				"maker":         o.Maker,
				"signer":        o.Signer,
				"tokenId":       o.TokenID.Int.String(),
				"makerAmount":   o.MakerAmount.Int.String(),
				"takerAmount":   o.TakerAmount.Int.String(),
				"side":          uint8(side),
				"signatureType": uint8(o.SignatureType),
				"timestamp":     strings.TrimSpace(o.Timestamp),
				"metadata":      meta,
				"builder":       bld,
			},
			"name":              "DepositWallet",
			"version":           "1",
			"chainId":           chainID.String(),
			"verifyingContract": o.Signer,
			"salt":              Bytes32Zero,
		},
	}

	raw, _, err := apitypes.TypedDataAndHash(td)
	if err != nil {
		return nil, err
	}
	return raw, nil
}

// SignOrderPOLY1271 builds the v2 "deposit wallet" (ERC-1271) signature wrapper.
// This matches the behavior of the official clob-client-v2 ExchangeOrderBuilderV2.
func SignOrderPOLY1271(pk *ecdsa.PrivateKey, domain OrderDomain, o Order) (sigHex string, digestHex string, err error) {
	innerHash, err := poly1271InnerTypedDataHash(domain, o)
	if err != nil {
		return "", "", err
	}
	innerSig, err := crypto.Sign(innerHash, pk)
	if err != nil {
		return "", "", err
	}
	innerSig[64] += 27

	appDS, err := domainSeparator(domain)
	if err != nil {
		return "", "", err
	}
	contentsHash, err := orderStructHash(o)
	if err != nil {
		return "", "", err
	}

	const orderTypeString = "Order(uint256 salt,address maker,address signer,uint256 tokenId,uint256 makerAmount,uint256 takerAmount,uint8 side,uint8 signatureType,uint256 timestamp,bytes32 metadata,bytes32 builder)"
	ctLen := len(orderTypeString)
	if ctLen > 0xFFFF {
		return "", "", errors.New("order type string too long")
	}
	lenBE := []byte{byte(ctLen >> 8), byte(ctLen & 0xFF)}

	out := make([]byte, 0, 65+32+32+ctLen+2)
	out = append(out, innerSig...)
	out = append(out, appDS.Bytes()...)
	out = append(out, contentsHash.Bytes()...)
	out = append(out, []byte(orderTypeString)...)
	out = append(out, lenBE...)

	return "0x" + hex.EncodeToString(out), "", nil
}

func SignAndAttach(pk *ecdsa.PrivateKey, domain OrderDomain, o Order) (Order, string, error) {
	var (
		sig    string
		digest string
		err    error
	)
	if o.SignatureType == SignatureTypePOLY1271 {
		sig, digest, err = SignOrderPOLY1271(pk, domain, o)
	} else {
		sig, digest, err = SignOrderEIP712(pk, domain, o)
	}
	if err != nil {
		return Order{}, "", err
	}
	o.Signature = sig
	return o, digest, nil
}
