// Package kmstest provides an in-memory fake of the AWS KMS signing API for tests.
package kmstest

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// Client is a fake KMS client holding its keys in memory. It implements GetPublicKey and Sign, checking the
// signing algorithm and message type of each request the way KMS does for the key's spec.
type Client struct {
	mu   sync.Mutex
	keys map[string]crypto.Signer
}

// New returns a Client with no keys.
func New() *Client {
	return &Client{keys: map[string]crypto.Signer{}}
}

// GenerateKey creates a key of keySpec under arn and returns it.
func (c *Client) GenerateKey(arn string, keySpec types.KeySpec) (crypto.Signer, error) {
	var k crypto.Signer
	var err error
	switch keySpec {
	case types.KeySpecEccNistP256:
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case types.KeySpecEccNistP384:
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case types.KeySpecEccNistEdwards25519:
		_, k, err = ed25519.GenerateKey(rand.Reader)
	case types.KeySpecMlDsa44:
		k, err = mldsa.GenerateKey(mldsa.MLDSA44())
	case types.KeySpecMlDsa65:
		k, err = mldsa.GenerateKey(mldsa.MLDSA65())
	case types.KeySpecMlDsa87:
		k, err = mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("kmstest: unsupported key spec %s", keySpec)
	}
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keys[arn] = k
	return k, nil
}

func (c *Client) key(arn *string) (crypto.Signer, error) {
	if arn == nil {
		return nil, fmt.Errorf("kmstest: KeyId is required")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	k, ok := c.keys[*arn]
	if !ok {
		return nil, fmt.Errorf("kmstest: no key %s", *arn)
	}
	return k, nil
}

func keySpec(k crypto.Signer) types.KeySpec {
	switch k := k.(type) {
	case *mldsa.PrivateKey:
		switch k.PublicKey().Parameters() {
		case mldsa.MLDSA44():
			return types.KeySpecMlDsa44
		case mldsa.MLDSA65():
			return types.KeySpecMlDsa65
		case mldsa.MLDSA87():
			return types.KeySpecMlDsa87
		}
	case ed25519.PrivateKey:
		return types.KeySpecEccNistEdwards25519
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			return types.KeySpecEccNistP256
		case elliptic.P384():
			return types.KeySpecEccNistP384
		}
	}
	panic(fmt.Sprintf("kmstest: unsupported key %T", k))
}

func (c *Client) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	k, err := c.key(in.KeyId)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(k.Public())
	if err != nil {
		return nil, err
	}
	return &kms.GetPublicKeyOutput{
		KeyId:     in.KeyId,
		KeySpec:   keySpec(k),
		KeyUsage:  types.KeyUsageTypeSignVerify,
		PublicKey: der,
	}, nil
}

func (c *Client) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	k, err := c.key(in.KeyId)
	if err != nil {
		return nil, err
	}

	var sig []byte
	switch k := k.(type) {
	case *mldsa.PrivateKey:
		if in.SigningAlgorithm != types.SigningAlgorithmSpecMlDsaShake256 {
			return nil, fmt.Errorf("kmstest: unsupported ML-DSA signing algorithm %s", in.SigningAlgorithm)
		}
		switch in.MessageType {
		case types.MessageTypeRaw, "":
			sig, err = k.Sign(nil, in.Message, nil)
		case types.MessageTypeExternalMu:
			sig, err = k.Sign(nil, in.Message, crypto.MLDSAMu)
		default:
			return nil, fmt.Errorf("kmstest: unsupported ML-DSA message type %s", in.MessageType)
		}
	case ed25519.PrivateKey:
		if in.SigningAlgorithm != types.SigningAlgorithmSpecEd25519Sha512 || in.MessageType != types.MessageTypeRaw {
			return nil, fmt.Errorf("kmstest: unsupported Ed25519 request %s %s", in.SigningAlgorithm, in.MessageType)
		}
		if len(in.Message) > 4096 {
			return nil, fmt.Errorf("kmstest: message too long: %d bytes", len(in.Message))
		}
		sig = ed25519.Sign(k, in.Message)
	case *ecdsa.PrivateKey:
		want := map[*elliptic.CurveParams]types.SigningAlgorithmSpec{
			elliptic.P256().Params(): types.SigningAlgorithmSpecEcdsaSha256,
			elliptic.P384().Params(): types.SigningAlgorithmSpecEcdsaSha384,
		}[k.Curve.Params()]
		if in.SigningAlgorithm != want || in.MessageType != types.MessageTypeDigest {
			return nil, fmt.Errorf("kmstest: unsupported ECDSA request %s %s", in.SigningAlgorithm, in.MessageType)
		}
		sig, err = ecdsa.SignASN1(rand.Reader, k, in.Message)
	}
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{KeyId: in.KeyId, Signature: sig, SigningAlgorithm: in.SigningAlgorithm}, nil
}
