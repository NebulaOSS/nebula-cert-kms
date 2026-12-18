package certkms

import (
	"context"
	"crypto/mldsa"
	"crypto/sha3"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/slackhq/nebula/cert"
)

// mldsaCurve describes a curve whose CA key is a bare ML-DSA key and whose signature is plain ML-DSA (FIPS 204) over
// the certificate bytes, with an empty context.
type mldsaCurve struct {
	mldsa   mldsa.Parameters
	keySpec types.KeySpec
}

var mldsaCurves = map[cert.Curve]*mldsaCurve{
	cert.Curve_MLKEM1024_MLDSA87: {mldsa: mldsa.MLDSA87(), keySpec: types.KeySpecMlDsa87},
}

// MLDSACurves returns the post-quantum curves without a classical part this package can sign for with the version of
// Nebula it is built with.
func MLDSACurves() []cert.Curve {
	var out []cert.Curve
	for _, c := range []cert.Curve{cert.Curve_MLKEM1024_MLDSA87} {
		if c.Known() && !c.Hybrid() {
			out = append(out, c)
		}
	}
	return out
}

// BasicMLDSASigner builds a CASigner for a pure ML-DSA curve from a basic AWS config.
func BasicMLDSASigner(config AWSConfig, curve cert.Curve, mldsaARN string) (*CASigner, error) {
	client, err := NewKMSClient(config)
	if err != nil {
		return nil, err
	}
	return MLDSASigner(context.TODO(), client, curve, mldsaARN)
}

// MLDSASigner builds a CASigner for a pure ML-DSA curve, such as Curve_MLKEM1024_MLDSA87, from one ML-DSA KMS key.
//
// The signer computes the message representative μ itself and has KMS sign it as an EXTERNAL_MU message, so that,
// unlike a RAW message, a certificate's size is not limited to 4096 bytes.
func MLDSASigner(ctx context.Context, client KMSClient, curve cert.Curve, mldsaARN string) (*CASigner, error) {
	mc := mldsaCurves[curve]
	if mc == nil || !curve.Known() || curve.Hybrid() {
		return nil, fmt.Errorf("unsupported ML-DSA curve: %s", curve)
	}

	mk, err := newMLDSAKey(ctx, client, mldsaARN, mc.mldsa, mc.keySpec)
	if err != nil {
		return nil, err
	}

	return &CASigner{
		curve:     curve,
		publicKey: mk.pk.Bytes(),
		signerLambda: func(tbs []byte) ([]byte, error) {
			return mk.sign(context.TODO(), tbs, "")
		},
	}, nil
}

// mldsaKey is an ML-DSA KMS key.
type mldsaKey struct {
	client KMSClient
	arn    string
	pk     *mldsa.PublicKey
	// tr is H(pk, 64), FIPS 204 Algorithm 7, line 6.
	tr []byte
}

func newMLDSAKey(ctx context.Context, client KMSClient, arn string, params mldsa.Parameters, keySpec types.KeySpec) (*mldsaKey, error) {
	pub, err := kmsPublicKey(ctx, client, arn, keySpec)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA key: %w", err)
	}
	pk, ok := pub.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != params {
		return nil, fmt.Errorf("ML-DSA key: expected %s but got: %T", params, pub)
	}
	return &mldsaKey{
		client: client,
		arn:    arn,
		pk:     pk,
		tr:     sha3.SumSHAKE256(pk.Bytes(), 64),
	}, nil
}

// sign signs m with context ctx. KMS does not take an ML-DSA context string, so this computes μ and has KMS sign it
// as an EXTERNAL_MU message, then verifies the signature to ensure KMS, and our μ, behaved correctly.
func (k *mldsaKey) sign(ctx context.Context, m []byte, mldsaCtx string) ([]byte, error) {
	out, err := k.client.Sign(ctx, &kms.SignInput{
		KeyId:            aws.String(k.arn),
		Message:          externalMu(k.tr, mldsaCtx, m),
		MessageType:      types.MessageTypeExternalMu,
		SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
	})
	if err != nil {
		return nil, fmt.Errorf("ML-DSA sign: %w", err)
	}
	if err := mldsa.Verify(k.pk, m, out.Signature, &mldsa.Options{Context: mldsaCtx}); err != nil {
		return nil, fmt.Errorf("certkms: ML-DSA signature returned by KMS is invalid: %w", err)
	}
	return out.Signature, nil
}

// externalMu returns the ML-DSA message representative μ of FIPS 204 Algorithm 2 and 7 for message m and context
// ctx, given tr = H(pk, 64): H(tr || 0 || len(ctx) || ctx || m, 64).
func externalMu(tr []byte, ctx string, m []byte) []byte {
	h := sha3.NewSHAKE256()
	h.Write(tr)
	h.Write([]byte{0, byte(len(ctx))})
	h.Write([]byte(ctx))
	h.Write(m)
	mu := make([]byte, 64)
	h.Read(mu)
	return mu
}
