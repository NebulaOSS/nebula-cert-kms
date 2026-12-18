//go:build !windows

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/slackhq/nebula/cert"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_caSummary(t *testing.T) {
	assert.Equal(t, "ca <flags>: create a self signed certificate authority", caSummary())
}

func Test_caHelp(t *testing.T) {
	ob := &bytes.Buffer{}
	caHelp(ob)
	assert.Equal(
		t,
		"Usage of "+os.Args[0]+" ca <flags>: create a self signed certificate authority\n"+
			"  Pass \"-\" to any path flag to read from stdin or write to stdout.\n"+
			"  -arn string\n"+
			"    \tAWS ARN of the KMS key (ECC_NIST_P256 or ECC_NIST_EDWARDS25519). For hybrid curves, the classical key. Not used for pure ML-DSA curves\n"+
			"  -assume-role string\n"+
			"    \tOptional: AWS AssumeRole\n"+
			"  -curve string\n"+
			"    \tCurve: "+curveNames()+" (default \"P256\")\n"+
			"  -duration duration\n"+
			"    \tOptional: amount of time the certificate should be valid for. Valid time units are seconds: \"s\", minutes: \"m\", hours: \"h\" (default 8760h0m0s)\n"+
			"  -groups string\n"+
			"    \tOptional: comma separated list of groups. This will limit which groups subordinate certs can use\n"+
			"  -mldsa-arn string\n"+
			"    \tRequired for hybrid and pure ML-DSA curves: AWS ARN of the ML-DSA KMS key\n"+
			"  -name string\n"+
			"    \tRequired: name of the certificate authority\n"+
			"  -networks string\n"+
			"    \tOptional: comma separated list of ip address and network in CIDR notation. This will limit which ip addresses and networks subordinate certs can use in networks\n"+
			"  -out-crt string\n"+
			"    \tOptional: path to write the certificate to (default \"ca.crt\")\n"+
			"  -out-qr string\n"+
			"    \tOptional: output a qr code image (png) of the certificate\n"+
			"  -profile string\n"+
			"    \tOptional: AWS Profile\n"+
			"  -region string\n"+
			"    \tOptional: AWS Region\n"+
			"  -unsafe-networks string\n"+
			"    \tOptional: comma separated list of ip address and network in CIDR notation. This will limit which ip addresses and networks subordinate certs can use in unsafe networks\n"+
			"  -version uint\n"+
			"    \tOptional: version of the certificate format to use (default 2)\n",
		ob.String(),
	)
}

func Test_ca(t *testing.T) {
	ob := &bytes.Buffer{}
	eb := &bytes.Buffer{}

	// required args
	assertHelpError(t, ca(
		[]string{"-version", "1", "-out-crt", "nope", "duration", "100m"}, ob, eb,
	), "-name is required")
	assert.Equal(t, "", ob.String())
	assert.Equal(t, "", eb.String())

	// ipv4 only ips
	assertHelpError(t, ca([]string{"-version", "1", "-name", "ipv6", "-arn", "arn", "-networks", "100::100/100"}, ob, eb), "invalid -networks definition: v1 certificates can only be ipv4, have 100::100/100")
	assert.Equal(t, "", ob.String())
	assert.Equal(t, "", eb.String())

	// ipv4 only subnets
	assertHelpError(t, ca([]string{"-version", "1", "-name", "ipv6", "-arn", "arn", "-unsafe-networks", "100::100/100"}, ob, eb), "invalid -unsafe-networks definition: v1 certificates can only be ipv4, have 100::100/100")
	assert.Equal(t, "", ob.String())
	assert.Equal(t, "", eb.String())

	// curves
	assertHelpError(t, ca([]string{"-name", "test", "-arn", "arn", "-curve", "nope"}, ob, eb), "invalid -curve nope, must be one of: "+curveNames())
	assertHelpError(t, ca([]string{"-name", "test", "-arn", "arn", "-curve", "Ed25519-MLKEM768-MLDSA65"}, ob, eb), "-mldsa-arn is required for curve Ed25519-MLKEM768-MLDSA65")
	assertHelpError(t, ca([]string{"-name", "test", "-arn", "arn", "-mldsa-arn", "arn2"}, ob, eb), "-mldsa-arn is only valid for hybrid and ML-DSA curves")
	assertHelpError(t, ca([]string{"-version", "1", "-name", "test", "-arn", "arn", "-mldsa-arn", "arn2", "-curve", "Ed25519-MLKEM768-MLDSA65"}, ob, eb), "-curve Ed25519-MLKEM768-MLDSA65 does not support -version 1")
	assertHelpError(t, ca([]string{"-name", "test", "-arn", "arn", "-curve", "MLKEM1024-MLDSA87"}, ob, eb), "-mldsa-arn is required for curve MLKEM1024-MLDSA87")
	assertHelpError(t, ca([]string{"-name", "test", "-arn", "arn", "-mldsa-arn", "arn2", "-curve", "MLKEM1024-MLDSA87"}, ob, eb), "-arn is not used for curve MLKEM1024-MLDSA87, use -mldsa-arn")
	assertHelpError(t, ca([]string{"-version", "1", "-name", "test", "-mldsa-arn", "arn2", "-curve", "MLKEM1024-MLDSA87"}, ob, eb), "-curve MLKEM1024-MLDSA87 does not support -version 1")
	assert.Equal(t, "", ob.String())
	assert.Equal(t, "", eb.String())

	useFakeKMS(t)
	dir := t.TempDir()
	crtPath := filepath.Join(dir, "test.crt")

	// key spec must match the curve
	ob.Reset()
	eb.Reset()
	require.ErrorContains(t, ca([]string{"-name", "test", "-arn", "ed25519", "-out-crt", crtPath}, ob, eb), "KMS key type is invalid, expected P256")
	require.NoFileExists(t, crtPath)

	// test proper cert with removed empty groups and subnets
	ob.Reset()
	eb.Reset()
	args := []string{"-version", "1", "-name", "test", "-arn", "p256", "-duration", "100m", "-groups", "1,,   2    ,        ,,,3,4,5", "-out-crt", crtPath}
	require.NoError(t, ca(args, ob, eb))
	assert.Equal(t, "", ob.String())
	assert.Equal(t, "", eb.String())

	// read cert files
	rb, _ := os.ReadFile(crtPath)
	lCrt, b, err := cert.UnmarshalCertificateFromPEM(rb)
	assert.Empty(t, b)
	require.NoError(t, err)

	assert.Equal(t, cert.Version1, lCrt.Version())
	assert.Equal(t, cert.Curve_P256, lCrt.Curve())
	assert.Equal(t, "test", lCrt.Name())
	assert.Empty(t, lCrt.Networks())
	assert.True(t, lCrt.IsCA())
	assert.Equal(t, []string{"1", "2", "3", "4", "5"}, lCrt.Groups())
	assert.Empty(t, lCrt.UnsafeNetworks())
	assert.Len(t, lCrt.PublicKey(), 65)
	assert.Equal(t, time.Duration(time.Minute*100), lCrt.NotAfter().Sub(lCrt.NotBefore()))
	assert.Equal(t, "", lCrt.Issuer())
	assert.True(t, lCrt.CheckSignature(lCrt.PublicKey()))

	// test that we won't overwrite existing certificate file
	ob.Reset()
	eb.Reset()
	require.EqualError(t, ca(args, ob, eb), "refusing to overwrite existing CA cert: "+crtPath)
	assert.Equal(t, "", ob.String())
	assert.Equal(t, "", eb.String())
}

func Test_caCurves(t *testing.T) {
	useFakeKMS(t)

	tests := []struct {
		curve     string
		version   string
		arns      []string
		want      cert.Curve
		pubKeyLen int
	}{
		{"P256", "1", []string{"-arn", "p256"}, cert.Curve_P256, 65},
		{"P256", "2", []string{"-arn", "p256"}, cert.Curve_P256, 65},
		{"25519", "1", []string{"-arn", "ed25519"}, cert.Curve_CURVE25519, 32},
		{"25519", "2", []string{"-arn", "ed25519"}, cert.Curve_CURVE25519, 32},
		{"Ed25519-MLKEM768-MLDSA65", "2", []string{"-arn", "ed25519", "-mldsa-arn", "mldsa65"}, cert.Curve_Ed25519_MLKEM768_MLDSA65, 1952 + 32},
		{"P384-MLKEM1024-MLDSA87", "2", []string{"-arn", "p384", "-mldsa-arn", "mldsa87"}, cert.Curve_P384_MLKEM1024_MLDSA87, 2592 + 97},
		{"MLKEM1024-MLDSA87", "2", []string{"-mldsa-arn", "mldsa87"}, cert.Curve_MLKEM1024_MLDSA87, 2592},
	}
	for _, tt := range tests {
		t.Run(tt.curve+"/v"+tt.version, func(t *testing.T) {
			if !slices.Contains(supportedCurves(), tt.want) {
				t.Skipf("%s is not supported by this version of nebula", tt.want)
			}
			crtPath := filepath.Join(t.TempDir(), "ca.crt")
			ob := &bytes.Buffer{}
			eb := &bytes.Buffer{}
			args := append([]string{"-curve", tt.curve, "-version", tt.version, "-name", "test", "-out-crt", crtPath}, tt.arns...)
			require.NoError(t, ca(args, ob, eb))
			assert.Empty(t, ob.String())
			assert.Empty(t, eb.String())

			rb, err := os.ReadFile(crtPath)
			require.NoError(t, err)
			c, rest, err := cert.UnmarshalCertificateFromPEM(rb)
			require.NoError(t, err)
			assert.Empty(t, rest)
			assert.Equal(t, tt.want, c.Curve())
			assert.Equal(t, tt.version, fmt.Sprint(uint(c.Version())))
			assert.Len(t, c.PublicKey(), tt.pubKeyLen)
			assert.True(t, c.CheckSignature(c.PublicKey()))
		})
	}

	// the wrong ML-DSA key
	crtPath := filepath.Join(t.TempDir(), "ca.crt")
	require.ErrorContains(t, ca([]string{"-curve", "Ed25519-MLKEM768-MLDSA65", "-name", "test", "-out-crt", crtPath, "-arn", "ed25519", "-mldsa-arn", "mldsa87"}, &bytes.Buffer{}, &bytes.Buffer{}), "expected ML_DSA_65")
	require.NoFileExists(t, crtPath)
}
