//go:build !windows

package main

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/slackhq/nebula/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_signSummary(t *testing.T) {
	assert.Equal(t, "sign <flags>: create and sign a certificate", signSummary())
}

func Test_signHelp(t *testing.T) {
	ob := &bytes.Buffer{}
	signHelp(ob)
	assert.Equal(
		t,
		"Usage of "+os.Args[0]+" sign <flags>: create and sign a certificate\n"+
			"  Pass \"-\" to any path flag to read from stdin or write to stdout.\n"+
			"  -arn string\n"+
			"    \tAWS ARN of the KMS key (ECC_NIST_P256 or ECC_NIST_EDWARDS25519). For hybrid curves, the classical key. Not used for pure ML-DSA curves\n"+
			"  -assume-role string\n"+
			"    \tOptional: AWS AssumeRole\n"+
			"  -ca-crt string\n"+
			"    \tOptional: path to the signing CA cert (default \"ca.crt\")\n"+
			"  -duration duration\n"+
			"    \tOptional: how long the cert should be valid for. The default is 1 second before the signing cert expires. Valid time units are seconds: \"s\", minutes: \"m\", hours: \"h\"\n"+
			"  -groups string\n"+
			"    \tOptional: comma separated list of groups\n"+
			"  -in-pub string\n"+
			"    \tOptional (if out-key not set): path to read a previously generated public key\n"+
			"  -mldsa-arn string\n"+
			"    \tRequired for hybrid and pure ML-DSA curves: AWS ARN of the ML-DSA KMS key\n"+
			"  -name string\n"+
			"    \tRequired: name of the cert, usually a hostname\n"+
			"  -networks string\n"+
			"    \tRequired: comma separated list of ip address and network in CIDR notation to assign to this cert\n"+
			"  -out-crt string\n"+
			"    \tOptional: path to write the certificate to\n"+
			"  -out-key string\n"+
			"    \tOptional (if in-pub not set): path to write the private key to\n"+
			"  -out-qr string\n"+
			"    \tOptional: output a qr code image (png) of the certificate\n"+
			"  -profile string\n"+
			"    \tOptional: AWS Profile\n"+
			"  -region string\n"+
			"    \tOptional: AWS Region\n"+
			"  -unsafe-networks string\n"+
			"    \tOptional: comma separated list of ip address and network in CIDR notation. Unsafe networks this cert can route for\n"+
			"  -version uint\n"+
			"    \tOptional: version of the certificate format to use, the default is to create both v1 and v2 certificates.\n",
		ob.String(),
	)
}

func Test_signCert(t *testing.T) {
	ob := &bytes.Buffer{}
	eb := &bytes.Buffer{}

	// required args
	assertHelpError(t, signCert(
		[]string{"-version", "1", "-ca-crt", "./nope", "-arn", "nope", "-networks", "1.1.1.1/24", "-out-key", "nope", "-out-crt", "nope"}, ob, eb,
	), "-name is required")
	assert.Empty(t, ob.String())
	assert.Empty(t, eb.String())

	assertHelpError(t, signCert(
		[]string{"-version", "1", "-ca-crt", "./nope", "-arn", "nope", "-name", "test", "-out-key", "nope", "-out-crt", "nope"}, ob, eb,
	), "-networks is required")
	assert.Empty(t, ob.String())
	assert.Empty(t, eb.String())

	// cannot set -in-pub and -out-key
	assertHelpError(t, signCert(
		[]string{"-version", "1", "-ca-crt", "./nope", "-arn", "nope", "-name", "test", "-in-pub", "nope", "-networks", "1.1.1.1/24", "-out-crt", "nope", "-out-key", "nope"}, ob, eb,
	), "cannot set both -in-pub and -out-key")
	assert.Empty(t, ob.String())
	assert.Empty(t, eb.String())

	client := useFakeKMS(t)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	require.NoError(t, ca([]string{"-name", "ca", "-arn", "p256", "-groups", "1,2,3", "-networks", "10.1.0.0/16", "-out-crt", caPath}, ob, eb))
	caCert := readCert(t, caPath)[0]

	// a missing ca
	require.ErrorContains(t, signCert([]string{"-ca-crt", filepath.Join(dir, "nope"), "-arn", "p256", "-name", "test", "-networks", "10.1.0.1/24"}, ob, eb), "error while reading ca-crt")

	// the arn must match the ca
	_, err := client.GenerateKey("other-p256", types.KeySpecEccNistP256)
	require.NoError(t, err)
	require.EqualError(t, signCert([]string{"-ca-crt", caPath, "-arn", "other-p256", "-name", "test", "-networks", "10.1.0.1/24", "-out-crt", filepath.Join(dir, "x.crt"), "-out-key", filepath.Join(dir, "x.key")}, ob, eb), "refusing to sign, root certificate does not match arn Public Key")
	require.NoFileExists(t, filepath.Join(dir, "x.crt"))

	// -mldsa-arn is only for hybrid CAs
	assertHelpError(t, signCert([]string{"-ca-crt", caPath, "-arn", "p256", "-mldsa-arn", "mldsa65", "-name", "test", "-networks", "10.1.0.1/24"}, ob, eb), "-mldsa-arn is only valid for hybrid and ML-DSA curves")

	// ca constraints are enforced
	require.ErrorContains(t, signCert([]string{"-ca-crt", caPath, "-arn", "p256", "-name", "test", "-networks", "10.2.0.1/24", "-out-crt", filepath.Join(dir, "x.crt"), "-out-key", filepath.Join(dir, "x.key")}, ob, eb), "outside the limitations of the signing ca")
	require.ErrorContains(t, signCert([]string{"-ca-crt", caPath, "-arn", "p256", "-name", "test", "-networks", "10.1.0.1/24", "-groups", "4", "-out-crt", filepath.Join(dir, "x.crt"), "-out-key", filepath.Join(dir, "x.key")}, ob, eb), "not present on the signing ca")

	// v1 certificates need a single ipv4 address
	assertHelpError(t, signCert([]string{"-ca-crt", caPath, "-arn", "p256", "-name", "test", "-networks", "10.1.0.1/24,10.1.0.2/24", "-out-crt", filepath.Join(dir, "x.crt"), "-out-key", filepath.Join(dir, "x.key")}, ob, eb), "invalid -networks definition: v1 certificates can only have a single ipv4 address")

	// a proper cert, with removed empty groups
	ob.Reset()
	eb.Reset()
	crtPath := filepath.Join(dir, "test.crt")
	keyPath := filepath.Join(dir, "test.key")
	args := []string{"-ca-crt", caPath, "-arn", "p256", "-name", "test", "-networks", "10.1.0.1/24", "-groups", "1,,  2  ,,", "-duration", "10m", "-out-crt", crtPath, "-out-key", keyPath}
	require.NoError(t, signCert(args, ob, eb))
	assert.Empty(t, ob.String())
	assert.Empty(t, eb.String())

	crts := readCert(t, crtPath)
	require.Len(t, crts, 2)
	rawKey, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	priv, _, keyCurve, err := cert.UnmarshalPrivateKeyFromPEM(rawKey)
	require.NoError(t, err)
	assert.Equal(t, cert.Curve_P256, keyCurve)

	fp, err := caCert.Fingerprint()
	require.NoError(t, err)
	for i, c := range crts {
		assert.Equal(t, cert.Version(i+1), c.Version())
		assert.Equal(t, "test", c.Name())
		assert.Equal(t, []string{"1", "2"}, c.Groups())
		assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24")}, c.Networks())
		assert.Equal(t, 10*time.Minute, c.NotAfter().Sub(c.NotBefore()))
		assert.Equal(t, fp, c.Issuer())
		require.NoError(t, c.VerifyPrivateKey(cert.Curve_P256, priv))
	}
	verifyCerts(t, []cert.Certificate{caCert}, crts)

	// we won't overwrite the cert or key
	require.EqualError(t, signCert(args, ob, eb), "refusing to overwrite existing cert: "+crtPath)
	require.NoError(t, os.Remove(crtPath))
	require.EqualError(t, signCert(args, ob, eb), "refusing to overwrite existing key: "+keyPath)
	require.NoFileExists(t, crtPath)

	// -in-pub, -version 2 and v6 networks
	pub, _, err := cert.GenerateKeypair(cert.Curve_P256)
	require.NoError(t, err)
	pubPath := filepath.Join(dir, "in.pub")
	require.NoError(t, os.WriteFile(pubPath, cert.MarshalPublicKeyToPEM(cert.Curve_P256, pub), 0600))
	crtPath = filepath.Join(dir, "in.crt")
	require.NoError(t, signCert([]string{"-ca-crt", caPath, "-arn", "p256", "-version", "2", "-name", "in", "-networks", "10.1.0.5/24", "-in-pub", pubPath, "-out-crt", crtPath}, ob, eb))
	crts = readCert(t, crtPath)
	require.Len(t, crts, 1)
	assert.Equal(t, cert.Version2, crts[0].Version())
	assert.Equal(t, pub, crts[0].PublicKey())
	verifyCerts(t, []cert.Certificate{caCert}, crts)

	// an -in-pub on another curve
	x, _, err := cert.GenerateKeypair(cert.Curve_CURVE25519)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(pubPath, cert.MarshalPublicKeyToPEM(cert.Curve_CURVE25519, x), 0600))
	require.EqualError(t, signCert([]string{"-ca-crt", caPath, "-arn", "p256", "-name", "in2", "-networks", "10.1.0.6/24", "-in-pub", pubPath, "-out-crt", filepath.Join(dir, "in2.crt")}, ob, eb), "curve of in-pub does not match ca")
}

type signCurveTest struct {
	curve cert.Curve
	// arn and mldsaArn are the test key names, see kmsTestKeys, to pass with the flag of that name
	arn      string
	mldsaArn string
	// versions is the certificates sign creates by default
	versions []cert.Version
}

var signCurveTests = []signCurveTest{
	{cert.Curve_P256, "p256", "", []cert.Version{cert.Version1, cert.Version2}},
	{cert.Curve_CURVE25519, "ed25519", "", []cert.Version{cert.Version1, cert.Version2}},
	{cert.Curve_Ed25519_MLKEM768_MLDSA65, "ed25519", "mldsa65", []cert.Version{cert.Version2}},
	{cert.Curve_P384_MLKEM1024_MLDSA87, "p384", "mldsa87", []cert.Version{cert.Version2}},
	{cert.Curve_MLKEM1024_MLDSA87, "", "mldsa87", []cert.Version{cert.Version2}},
}

func Test_signCurves(t *testing.T) {
	useFakeKMS(t)
	for _, tt := range signCurveTests {
		t.Run(tt.curve.String(), func(t *testing.T) {
			testSignCurve(t, tt, func(name string) string { return name })
		})
	}
}

// Test_signCurvesKMS is Test_signCurves with real KMS keys, for the curves whose keys are set in the environment, see
// kmsTestKeys. AWS credentials and region come from the environment too, such as AWS_PROFILE and AWS_REGION.
func Test_signCurvesKMS(t *testing.T) {
	for _, tt := range signCurveTests {
		t.Run(tt.curve.String(), func(t *testing.T) {
			testSignCurve(t, tt, func(name string) string { return realKMSKey(t, name) })
		})
	}
}

// testSignCurve makes a CA and signs a host certificate with it. key returns the ARN of a test key by name.
func testSignCurve(t *testing.T, tt signCurveTest, key func(name string) string) {
	if !slices.Contains(supportedCurves(), tt.curve) {
		t.Skipf("%s is not supported by this version of nebula", tt.curve)
	}
	var arns []string
	if tt.arn != "" {
		arns = append(arns, "-arn", key(tt.arn))
	}
	if tt.mldsaArn != "" {
		arns = append(arns, "-mldsa-arn", key(tt.mldsaArn))
	}

	ob := &bytes.Buffer{}
	eb := &bytes.Buffer{}
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.crt")
	require.NoError(t, ca(append([]string{"-curve", curveName(tt.curve), "-name", "ca", "-out-crt", caPath}, arns...), ob, eb))
	caCert := readCert(t, caPath)[0]

	crtPath := filepath.Join(dir, "host.crt")
	keyPath := filepath.Join(dir, "host.key")
	require.NoError(t, signCert(append([]string{"-ca-crt", caPath, "-name", "host", "-networks", "10.0.0.1/24", "-out-crt", crtPath, "-out-key", keyPath}, arns...), ob, eb))
	assert.Empty(t, ob.String())
	assert.Empty(t, eb.String())

	crts := readCert(t, crtPath)
	require.Len(t, crts, len(tt.versions))
	rawKey, err := os.ReadFile(keyPath)
	require.NoError(t, err)
	priv, _, keyCurve, err := cert.UnmarshalPrivateKeyFromPEM(rawKey)
	require.NoError(t, err)
	assert.Equal(t, tt.curve, keyCurve)
	for i, c := range crts {
		assert.Equal(t, tt.versions[i], c.Version())
		assert.Equal(t, tt.curve, c.Curve())
		require.NoError(t, c.VerifyPrivateKey(tt.curve, priv))
	}
	verifyCerts(t, []cert.Certificate{caCert}, crts)

	if isMLDSACurve(tt.curve) {
		// pure ML-DSA CAs take only the ML-DSA key, and only make v2 certificates
		assertHelpError(t, signCert([]string{"-ca-crt", caPath, "-arn", "mldsa87", "-name", "host2", "-networks", "10.0.0.2/24"}, ob, eb), "-mldsa-arn is required for curve "+curveName(tt.curve))
		assertHelpError(t, signCert([]string{"-ca-crt", caPath, "-arn", "p384", "-mldsa-arn", "mldsa87", "-name", "host2", "-networks", "10.0.0.2/24"}, ob, eb), "-arn is not used for curve "+curveName(tt.curve)+", use -mldsa-arn")
		assertHelpError(t, signCert(append([]string{"-ca-crt", caPath, "-version", "1", "-name", "host2", "-networks", "10.0.0.2/24"}, arns...), ob, eb), "a "+curveName(tt.curve)+" CA is incompatible with version 1 certificates")
	}
	if tt.curve.Hybrid() {
		// hybrid CAs need both keys, and only make v2 certificates
		assertHelpError(t, signCert([]string{"-ca-crt", caPath, "-arn", key(tt.arn), "-name", "host2", "-networks", "10.0.0.2/24"}, ob, eb), "-mldsa-arn is required for curve "+curveName(tt.curve))
		assertHelpError(t, signCert(append([]string{"-ca-crt", caPath, "-version", "1", "-name", "host2", "-networks", "10.0.0.2/24"}, arns...), ob, eb), "a "+curveName(tt.curve)+" CA is incompatible with version 1 certificates")
	}
}

// readCert reads every certificate in the PEM file path.
func readCert(t *testing.T, path string) []cert.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var out []cert.Certificate
	for len(b) > 0 {
		var c cert.Certificate
		c, b, err = cert.UnmarshalCertificateFromPEM(b)
		require.NoError(t, err)
		out = append(out, c)
	}
	return out
}

// verifyCerts checks crts against a CAPool of cas.
func verifyCerts(t *testing.T, cas, crts []cert.Certificate) {
	t.Helper()
	pool := cert.NewCAPool()
	for _, c := range cas {
		require.NoError(t, pool.AddCA(c))
	}
	for _, c := range crts {
		_, err := pool.VerifyCertificate(time.Now(), c)
		require.NoError(t, err)
	}
}
