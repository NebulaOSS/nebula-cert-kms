package certkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/slackhq/nebula/cert"
)

// KMSClient is the subset of *kms.Client used to sign with hybrid curves.
type KMSClient interface {
	GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(ctx context.Context, params *kms.SignInput, optFns ...func(*kms.Options)) (*kms.SignOutput, error)
}

// hybridCurve describes how to sign with one hybrid curve's composite algorithm, RFC 10073.
type hybridCurve struct {
	// label is the RFC 10073 Label of the composite algorithm.
	label string

	mldsa        mldsa.Parameters
	mldsaKeySpec types.KeySpec

	classicalKeySpec types.KeySpec
	// classicalPublicKey encodes the classical public key as the composite public key holds it.
	classicalPublicKey func(pub crypto.PublicKey) ([]byte, error)
	// classicalSign signs M' with the classical KMS key.
	classicalSign func(ctx context.Context, client KMSClient, arn string, mp []byte) ([]byte, error)
	// classicalVerify checks the classical signature of M'.
	classicalVerify func(pub crypto.PublicKey, mp, sig []byte) bool
}

var hybridCurves = map[cert.Curve]*hybridCurve{
	cert.Curve_Ed25519_MLKEM768_MLDSA65: {
		label:        "COMPSIG-MLDSA65-Ed25519-SHA512",
		mldsa:        mldsa.MLDSA65(),
		mldsaKeySpec: types.KeySpecMlDsa65,

		classicalKeySpec:   types.KeySpecEccNistEdwards25519,
		classicalPublicKey: ed25519PublicKey,
		// RFC 10073 uses pure Ed25519 over M'.
		classicalSign:   kmsSignEd25519,
		classicalVerify: verifyEd25519,
	},
	cert.Curve_P384_MLKEM1024_MLDSA87: {
		label:        "COMPSIG-MLDSA87-ECDSA-P384-SHA512",
		mldsa:        mldsa.MLDSA87(),
		mldsaKeySpec: types.KeySpecMlDsa87,

		classicalKeySpec: types.KeySpecEccNistP384,
		classicalPublicKey: func(pub crypto.PublicKey) ([]byte, error) {
			pk, ok := pub.(*ecdsa.PublicKey)
			if !ok || pk.Curve != elliptic.P384() {
				return nil, fmt.Errorf("expected a P384 key but got: %T", pub)
			}
			// The uncompressed point.
			return pk.Bytes()
		},
		// RFC 10073 uses ECDSA P-384 over SHA-384(M'). The DER signature KMS returns may be high-s;
		// cert.TBSCertificate.SignWith normalizes it.
		classicalSign: func(ctx context.Context, client KMSClient, arn string, mp []byte) ([]byte, error) {
			h := sha512.Sum384(mp)
			out, err := client.Sign(ctx, &kms.SignInput{
				KeyId:            aws.String(arn),
				Message:          h[:],
				MessageType:      types.MessageTypeDigest,
				SigningAlgorithm: types.SigningAlgorithmSpecEcdsaSha384,
			})
			if err != nil {
				return nil, err
			}
			return out.Signature, nil
		},
		classicalVerify: func(pub crypto.PublicKey, mp, sig []byte) bool {
			h := sha512.Sum384(mp)
			return ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), h[:], sig)
		},
	},
}

// HybridCurves returns the hybrid curves this package can sign for with the version of Nebula it is built with.
func HybridCurves() []cert.Curve {
	var out []cert.Curve
	for _, c := range []cert.Curve{cert.Curve_Ed25519_MLKEM768_MLDSA65, cert.Curve_P384_MLKEM1024_MLDSA87} {
		if c.Known() && c.Hybrid() {
			out = append(out, c)
		}
	}
	return out
}

// BasicHybridSigner builds a CASigner from a basic AWS config. classicalARN is the Ed25519 or ECDSA key
// and mldsaARN the ML-DSA key the hybrid curve calls for.
func BasicHybridSigner(config AWSConfig, curve cert.Curve, classicalARN, mldsaARN string) (*CASigner, error) {
	client, err := newKMSClient(config)
	if err != nil {
		return nil, err
	}
	return HybridSigner(context.TODO(), client, curve, classicalARN, mldsaARN)
}

// HybridSigner builds a CASigner for curve from two KMS keys: classicalARN, the Ed25519 or ECDSA key, and
// mldsaARN, the ML-DSA key.
//
// KMS does not take an ML-DSA context string, which RFC 10073 requires, so the signer computes the message
// representative μ (FIPS 204 Algorithm 7, line 6) itself and has KMS sign it as an EXTERNAL_MU message.
func HybridSigner(ctx context.Context, client KMSClient, curve cert.Curve, classicalARN, mldsaARN string) (*CASigner, error) {
	hc := hybridCurves[curve]
	if hc == nil || !curve.Known() || !curve.Hybrid() {
		return nil, fmt.Errorf("unsupported hybrid curve: %s", curve)
	}

	mldsaPub, err := kmsPublicKey(ctx, client, mldsaARN, hc.mldsaKeySpec)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA key: %w", err)
	}
	mldsaPK, ok := mldsaPub.(*mldsa.PublicKey)
	if !ok || mldsaPK.Parameters() != hc.mldsa {
		return nil, fmt.Errorf("ML-DSA key: expected %s but got: %T", hc.mldsa, mldsaPub)
	}

	classicalPub, err := kmsPublicKey(ctx, client, classicalARN, hc.classicalKeySpec)
	if err != nil {
		return nil, fmt.Errorf("classical key: %w", err)
	}
	classicalBytes, err := hc.classicalPublicKey(classicalPub)
	if err != nil {
		return nil, fmt.Errorf("classical key: %w", err)
	}

	mldsaBytes := mldsaPK.Bytes()
	publicKey := append(append([]byte{}, mldsaBytes...), classicalBytes...)
	tr := sha3.SumSHAKE256(mldsaBytes, 64)

	signerLambda := func(tbs []byte) ([]byte, error) {
		mp := compositeMessage(hc.label, tbs)

		out, err := client.Sign(context.TODO(), &kms.SignInput{
			KeyId:            aws.String(mldsaARN),
			Message:          externalMu(tr, hc.label, mp),
			MessageType:      types.MessageTypeExternalMu,
			SigningAlgorithm: types.SigningAlgorithmSpecMlDsaShake256,
		})
		if err != nil {
			return nil, fmt.Errorf("ML-DSA sign: %w", err)
		}
		mldsaSig := out.Signature
		// Check the signatures to ensure KMS, and our μ, behaved correctly.
		if err := mldsa.Verify(mldsaPK, mp, mldsaSig, &mldsa.Options{Context: hc.label}); err != nil {
			return nil, fmt.Errorf("certkms: ML-DSA signature returned by KMS is invalid: %w", err)
		}

		classicalSig, err := hc.classicalSign(context.TODO(), client, classicalARN, mp)
		if err != nil {
			return nil, fmt.Errorf("classical sign: %w", err)
		}
		if !hc.classicalVerify(classicalPub, mp, classicalSig) {
			return nil, fmt.Errorf("certkms: classical signature returned by KMS is invalid")
		}

		return append(append([]byte{}, mldsaSig...), classicalSig...), nil
	}

	return &CASigner{
		curve:        curve,
		publicKey:    publicKey,
		signerLambda: signerLambda,
	}, nil
}

// kmsPublicKey fetches and parses the public key of the KMS key arn, which must be a signing key of keySpec.
func kmsPublicKey(ctx context.Context, client KMSClient, arn string, keySpec types.KeySpec) (crypto.PublicKey, error) {
	out, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(arn)})
	if err != nil {
		return nil, err
	}
	if out.KeySpec != keySpec {
		return nil, fmt.Errorf("KMS key %s has key spec %s, expected %s", arn, out.KeySpec, keySpec)
	}
	if out.KeyUsage != types.KeyUsageTypeSignVerify {
		return nil, fmt.Errorf("KMS key %s has key usage %s, expected %s", arn, out.KeyUsage, types.KeyUsageTypeSignVerify)
	}
	return x509.ParsePKIXPublicKey(out.PublicKey)
}

// compositePrefix is the Prefix of every RFC 10073 composite signature, §2.2.
const compositePrefix = "CompositeAlgorithmSignatures2025"

// compositeMessage returns M' of RFC 10073 §3.2 for message m, label and an empty ctx:
// Prefix || Label || len(ctx) || ctx || SHA-512(m).
func compositeMessage(label string, m []byte) []byte {
	sum := sha512.Sum512(m)
	out := make([]byte, 0, len(compositePrefix)+len(label)+1+len(sum))
	out = append(out, compositePrefix...)
	out = append(out, label...)
	out = append(out, 0)
	return append(out, sum[:]...)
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
