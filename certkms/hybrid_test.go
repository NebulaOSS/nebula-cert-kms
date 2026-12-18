package certkms

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"net/netip"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nebulaoss/nebula-cert-kms/certkms/kmstest"
	"github.com/slackhq/nebula/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newFakeKMS(t *testing.T) *kmstest.Client {
	client := kmstest.New()
	for arn, spec := range map[string]types.KeySpec{
		"mldsa65": types.KeySpecMlDsa65,
		"mldsa87": types.KeySpecMlDsa87,
		"ed25519": types.KeySpecEccNistEdwards25519,
		"p384":    types.KeySpecEccNistP384,
		"p256":    types.KeySpecEccNistP256,
	} {
		_, err := client.GenerateKey(arn, spec)
		require.NoError(t, err)
	}
	return client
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

func TestMLDSASigner(t *testing.T) {
	require.Equal(t, []cert.Curve{cert.Curve_MLKEM1024_MLDSA87}, MLDSACurves())
	client := newFakeKMS(t)
	curve := cert.Curve_MLKEM1024_MLDSA87

	s, err := MLDSASigner(context.Background(), client, curve, "mldsa87")
	require.NoError(t, err)
	assert.Equal(t, curve, s.Curve())
	assert.Len(t, s.PublicKey(), mldsa.MLDSA87PublicKeySize)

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
	require.NoError(t, pool.AddCA(ca))
	_, err = pool.VerifyCertificate(now, host)
	require.NoError(t, err)

	// a message larger than KMS's RAW limit still signs
	sig, err := s.CertSignerLambda()(make([]byte, 8192))
	require.NoError(t, err)
	assert.Len(t, sig, mldsa.MLDSA87SignatureSize)

	_, err = MLDSASigner(context.Background(), client, curve, "mldsa65")
	require.ErrorContains(t, err, "KMS key mldsa65 has key spec ML_DSA_65, expected ML_DSA_87")
	_, err = MLDSASigner(context.Background(), client, curve, "p384")
	require.ErrorContains(t, err, "expected ML_DSA_87")
	_, err = MLDSASigner(context.Background(), client, cert.Curve_P384_MLKEM1024_MLDSA87, "mldsa87")
	require.ErrorContains(t, err, "unsupported ML-DSA curve")
}
