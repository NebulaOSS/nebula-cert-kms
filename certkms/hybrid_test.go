package certkms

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
	"net/netip"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/slackhq/nebula/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKMS is a KMSClient holding its keys in memory, checking requests the way KMS does.
type fakeKMS struct {
	keys map[string]crypto.Signer
}

func keySpec(k crypto.Signer) types.KeySpec {
	switch k := k.(type) {
	case *mldsa.PrivateKey:
		switch k.PublicKey().Parameters() {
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
	panic(fmt.Sprintf("unsupported key %T", k))
}

func (f *fakeKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	k, ok := f.keys[*in.KeyId]
	if !ok {
		return nil, fmt.Errorf("no key %s", *in.KeyId)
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

func (f *fakeKMS) Sign(_ context.Context, in *kms.SignInput, _ ...func(*kms.Options)) (*kms.SignOutput, error) {
	k, ok := f.keys[*in.KeyId]
	if !ok {
		return nil, fmt.Errorf("no key %s", *in.KeyId)
	}
	var sig []byte
	var err error
	switch k := k.(type) {
	case *mldsa.PrivateKey:
		if in.SigningAlgorithm != types.SigningAlgorithmSpecMlDsaShake256 || in.MessageType != types.MessageTypeExternalMu {
			return nil, fmt.Errorf("unexpected ML-DSA request %s %s", in.SigningAlgorithm, in.MessageType)
		}
		sig, err = k.Sign(nil, in.Message, crypto.MLDSAMu)
	case ed25519.PrivateKey:
		if in.SigningAlgorithm != types.SigningAlgorithmSpecEd25519Sha512 || in.MessageType != types.MessageTypeRaw {
			return nil, fmt.Errorf("unexpected Ed25519 request %s %s", in.SigningAlgorithm, in.MessageType)
		}
		sig = ed25519.Sign(k, in.Message)
	case *ecdsa.PrivateKey:
		if in.SigningAlgorithm != types.SigningAlgorithmSpecEcdsaSha384 || in.MessageType != types.MessageTypeDigest {
			return nil, fmt.Errorf("unexpected ECDSA request %s %s", in.SigningAlgorithm, in.MessageType)
		}
		sig, err = ecdsa.SignASN1(rand.Reader, k, in.Message)
	}
	if err != nil {
		return nil, err
	}
	return &kms.SignOutput{KeyId: in.KeyId, Signature: sig, SigningAlgorithm: in.SigningAlgorithm}, nil
}

func newFakeKMS(t *testing.T) *fakeKMS {
	mldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &fakeKMS{keys: map[string]crypto.Signer{
		"mldsa65": mldsa65,
		"mldsa87": mldsa87,
		"ed25519": ed,
		"p384":    p384,
		"p256":    p256,
	}}
}

var hybridTestKeys = map[cert.Curve][2]string{
	cert.Curve_Ed25519_MLKEM768_MLDSA65: {"ed25519", "mldsa65"},
	cert.Curve_P384_MLKEM1024_MLDSA87:   {"p384", "mldsa87"},
}

func TestHybridSigner(t *testing.T) {
	require.NotEmpty(t, HybridCurves())
	for _, curve := range HybridCurves() {
		t.Run(curve.String(), func(t *testing.T) {
			client := newFakeKMS(t)
			keys := hybridTestKeys[curve]
			s, err := HybridSigner(context.Background(), client, curve, keys[0], keys[1])
			require.NoError(t, err)
			assert.Equal(t, curve, s.Curve())

			now := time.Now()
			caTBS := &cert.TBSCertificate{
				Version:   cert.Version2,
				Name:      "kms ca",
				NotBefore: now,
				NotAfter:  now.Add(time.Hour),
				PublicKey: s.PublicKey(),
				IsCA:      true,
				Curve:     curve,
			}
			ca, err := caTBS.SignWith(nil, curve, s.CertSignerLambda())
			require.NoError(t, err)
			assert.True(t, ca.CheckSignature(ca.PublicKey()))

			pub, _, err := cert.GenerateKeypair(curve)
			require.NoError(t, err)
			hostTBS := &cert.TBSCertificate{
				Version:   cert.Version2,
				Name:      "host",
				Networks:  []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
				NotBefore: now,
				NotAfter:  now.Add(time.Minute),
				PublicKey: pub,
				Curve:     curve,
			}
			host, err := hostTBS.SignWith(ca, curve, s.CertSignerLambda())
			require.NoError(t, err)

			pool := cert.NewCAPool()
			pem, err := ca.MarshalPEM()
			require.NoError(t, err)
			_, err = pool.AddCAFromPEM(pem)
			require.NoError(t, err)
			_, err = pool.VerifyCertificate(now, host)
			require.NoError(t, err)
		})
	}
}

func TestHybridSignerWrongKeys(t *testing.T) {
	client := newFakeKMS(t)
	curve := cert.Curve_Ed25519_MLKEM768_MLDSA65

	_, err := HybridSigner(context.Background(), client, curve, "ed25519", "mldsa87")
	require.ErrorContains(t, err, "ML-DSA key: KMS key mldsa87 has key spec ML_DSA_87, expected ML_DSA_65")

	_, err = HybridSigner(context.Background(), client, curve, "p256", "mldsa65")
	require.ErrorContains(t, err, "classical key: KMS key p256 has key spec ECC_NIST_P256, expected ECC_NIST_EDWARDS25519")

	// swapped
	_, err = HybridSigner(context.Background(), client, curve, "mldsa65", "ed25519")
	require.Error(t, err)

	_, err = HybridSigner(context.Background(), client, cert.Curve_P256, "p256", "mldsa65")
	require.ErrorContains(t, err, "unsupported hybrid curve")
}

func TestEd25519Signer(t *testing.T) {
	client := newFakeKMS(t)
	s, err := Ed25519Signer(context.Background(), client, "ed25519")
	require.NoError(t, err)
	assert.Equal(t, cert.Curve_CURVE25519, s.Curve())
	assert.Len(t, s.PublicKey(), ed25519.PublicKeySize)

	_, err = Ed25519Signer(context.Background(), client, "p256")
	require.ErrorContains(t, err, "KMS key p256 has key spec ECC_NIST_P256, expected ECC_NIST_EDWARDS25519")

	now := time.Now()
	pool := cert.NewCAPool()
	cas := map[cert.Version]cert.Certificate{}
	for _, v := range []cert.Version{cert.Version1, cert.Version2} {
		caTBS := &cert.TBSCertificate{
			Version:   v,
			Name:      "kms ca",
			NotBefore: now,
			NotAfter:  now.Add(time.Hour),
			PublicKey: s.PublicKey(),
			IsCA:      true,
			Curve:     cert.Curve_CURVE25519,
		}
		ca, err := caTBS.SignWith(nil, cert.Curve_CURVE25519, s.CertSignerLambda())
		require.NoError(t, err)
		assert.True(t, ca.CheckSignature(ca.PublicKey()))
		require.NoError(t, pool.AddCA(ca))
		cas[v] = ca
	}

	pub, _, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	for v, ca := range cas {
		hostTBS := &cert.TBSCertificate{
			Version:   v,
			Name:      "host",
			Networks:  []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
			NotBefore: now,
			NotAfter:  now.Add(time.Minute),
			PublicKey: pub,
			Curve:     cert.Curve_CURVE25519,
		}
		host, err := hostTBS.SignWith(ca, cert.Curve_CURVE25519, s.CertSignerLambda())
		require.NoError(t, err)
		_, err = pool.VerifyCertificate(now, host)
		require.NoError(t, err)
	}

	_, err = s.CertSignerLambda()(make([]byte, maxRawMessageSize+1))
	require.ErrorContains(t, err, "too large")
}
