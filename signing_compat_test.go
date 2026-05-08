package pmfast

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
)

func TestSignOrderEIP712_MatchesGethTypedData(t *testing.T) {
	pk, err := PrivateKeyFromHex(testPK)
	if err != nil {
		t.Fatal(err)
	}

	domain := OrderDomain{
		Name:              DefaultOrderDomainName,
		Version:           DefaultOrderDomainVersion,
		ChainID:           big.NewInt(137),
		VerifyingContract: common.HexToAddress(CTFExchangeAddress),
	}

	o := Order{
		Maker:         "0x14B73B974EB809f842c78d7f10705BbA6dE839EB",
		Signer:        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
		TokenID:       BigIntString{Int: new(big.Int).SetUint64(12345)},
		MakerAmount:   BigIntString{Int: big.NewInt(1000000)},
		TakerAmount:   BigIntString{Int: big.NewInt(2000000)},
		Side:          SideBuy,
		Expiration:    "0", // wire-only field (not signed)
		Signature:     "",
		Metadata:      Bytes32Zero,
		Builder:       Bytes32Zero,
		Salt:          BigIntNumber{Int: big.NewInt(42)},
		SignatureType: SignatureTypeGnosisSafe,
		Timestamp:     "1715140000000",
	}

	// New implementation.
	newSig, newDigest, err := SignOrderEIP712(pk, domain, o)
	if err != nil {
		t.Fatal(err)
	}

	// Old reference implementation via geth typed-data hashing.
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
		},
		PrimaryType: "Order",
		Domain: apitypes.TypedDataDomain{
			Name:              domain.Name,
			Version:           domain.Version,
			ChainId:           math.NewHexOrDecimal256(domain.ChainID.Int64()),
			VerifyingContract: domain.VerifyingContract.Hex(),
		},
		Message: apitypes.TypedDataMessage{
			"salt":          o.Salt.Int.String(),
			"maker":         o.Maker,
			"signer":        o.Signer,
			"tokenId":       o.TokenID.Int.String(),
			"makerAmount":   o.MakerAmount.Int.String(),
			"takerAmount":   o.TakerAmount.Int.String(),
			"side":          0,
			"signatureType": int(o.SignatureType),
			"timestamp":     o.Timestamp,
			"metadata":      o.Metadata,
			"builder":       o.Builder,
		},
	}

	raw, digest, err := apitypes.TypedDataAndHash(td)
	if err != nil {
		t.Fatal(err)
	}
	refSigBytes, err := crypto.Sign(raw, pk)
	if err != nil {
		t.Fatal(err)
	}
	refSigBytes[64] += 27
	refSig := "0x" + common.Bytes2Hex(refSigBytes)

	if newDigest != digest {
		t.Fatalf("digest mismatch: new=%s ref=%s", newDigest, digest)
	}
	if newSig != refSig {
		t.Fatalf("signature mismatch: new=%s ref=%s", newSig, refSig)
	}
}
