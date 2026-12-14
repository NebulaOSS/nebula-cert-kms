package certkms

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/slackhq/nebula/cert"
)

// CASigner signs Nebula certificates with one or more AWS KMS keys: an Ed25519 key for Curve_CURVE25519, or for a
// hybrid curve an RFC 10073 composite of an ML-DSA key and a classical key.
type CASigner struct {
	curve        cert.Curve
	publicKey    []byte
	signerLambda cert.SignerLambda
}

// Curve returns the curve this signer signs for.
func (s *CASigner) Curve() cert.Curve {
	return s.curve
}

// PublicKey returns the CA public key as it is stored in a Nebula CA certificate.
func (s *CASigner) PublicKey() []byte {
	return s.publicKey
}

func (s *CASigner) CertSignerLambda() cert.SignerLambda {
	return s.signerLambda
}

// maxRawMessageSize is the largest RAW message KMS will sign.
const maxRawMessageSize = 4096

// BasicEd25519Signer builds a Curve_CURVE25519 CASigner from a basic AWS config.
func BasicEd25519Signer(config AWSConfig, arn string) (*CASigner, error) {
	client, err := newKMSClient(config)
	if err != nil {
		return nil, err
	}
	return Ed25519Signer(context.TODO(), client, arn)
}

// Ed25519Signer builds a Curve_CURVE25519 CASigner from an ECC_NIST_EDWARDS25519 KMS key. Nebula signs certificates
// with pure Ed25519, which KMS calls ED25519_SHA_512 with a RAW message, so a certificate's signed bytes must fit in
// a KMS RAW message (4096 bytes).
func Ed25519Signer(ctx context.Context, client KMSClient, arn string) (*CASigner, error) {
	pub, err := kmsPublicKey(ctx, client, arn, types.KeySpecEccNistEdwards25519)
	if err != nil {
		return nil, err
	}
	pk, err := ed25519PublicKey(pub)
	if err != nil {
		return nil, err
	}

	return &CASigner{
		curve:     cert.Curve_CURVE25519,
		publicKey: pk,
		signerLambda: func(tbs []byte) ([]byte, error) {
			if len(tbs) > maxRawMessageSize {
				return nil, fmt.Errorf("certificate is too large to sign with KMS Ed25519: %d bytes, the limit is %d", len(tbs), maxRawMessageSize)
			}
			sig, err := kmsSignEd25519(context.TODO(), client, arn, tbs)
			if err != nil {
				return nil, fmt.Errorf("Ed25519 sign: %w", err)
			}
			if !verifyEd25519(pub, tbs, sig) {
				return nil, fmt.Errorf("certkms: Ed25519 signature returned by KMS is invalid")
			}
			return sig, nil
		},
	}, nil
}

func ed25519PublicKey(pub crypto.PublicKey) ([]byte, error) {
	pk, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected an Ed25519 key but got: %T", pub)
	}
	return pk, nil
}

// kmsSignEd25519 signs m with pure Ed25519, which KMS calls ED25519_SHA_512 with a RAW message.
func kmsSignEd25519(ctx context.Context, client KMSClient, arn string, m []byte) ([]byte, error) {
	out, err := client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(arn),
		Message:          m,
		MessageType:      types.MessageTypeRaw,
		SigningAlgorithm: types.SigningAlgorithmSpecEd25519Sha512,
	})
	if err != nil {
		return nil, err
	}
	return out.Signature, nil
}

func verifyEd25519(pub crypto.PublicKey, m, sig []byte) bool {
	return ed25519.Verify(pub.(ed25519.PublicKey), m, sig)
}
