package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/nebulaoss/nebula-cert-kms/certkms"
	"github.com/slackhq/nebula/cert"
)

type awsFlags struct {
	assumeRole *string
	profile    *string
	region     *string
	arn        *string
	mldsaArn   *string
}

func newAWSFlags(set *flag.FlagSet) *awsFlags {
	return &awsFlags{
		assumeRole: set.String("assume-role", "", "Optional: AWS AssumeRole"),
		profile:    set.String("profile", "", "Optional: AWS Profile"),
		region:     set.String("region", "", "Optional: AWS Region"),
		arn:        set.String("arn", "", "AWS ARN of the KMS key (ECC_NIST_P256 or ECC_NIST_EDWARDS25519). For hybrid curves, the classical key. Not used for pure ML-DSA curves"),
		mldsaArn:   set.String("mldsa-arn", "", "Required for hybrid and pure ML-DSA curves: AWS ARN of the ML-DSA KMS key"),
	}
}

// supportedCurves returns the curves a KMS backed CA can use.
func supportedCurves() []cert.Curve {
	curves := []cert.Curve{cert.Curve_P256, cert.Curve_CURVE25519}
	curves = append(curves, certkms.HybridCurves()...)
	return append(curves, certkms.MLDSACurves()...)
}

// isMLDSACurve reports whether curve signs with an ML-DSA key alone.
func isMLDSACurve(curve cert.Curve) bool {
	return slices.Contains(certkms.MLDSACurves(), curve)
}

func curveNames() string {
	var names []string
	for _, c := range supportedCurves() {
		names = append(names, curveName(c))
	}
	return strings.Join(names, ", ")
}

// curveName returns the name of c as nebula-cert -curve shows it.
func curveName(c cert.Curve) string {
	for _, name := range cert.CurveFlags() {
		if cc, ok := cert.CurveByName(name); ok && cc == c {
			return name
		}
	}
	return c.String()
}

func parseCurve(name string) (cert.Curve, error) {
	c, ok := cert.CurveByName(name)
	if !ok || !slices.Contains(supportedCurves(), c) {
		return 0, newHelpErrorf("invalid -curve %s, must be one of: %s", name, curveNames())
	}
	return c, nil
}

// checkFIPS rejects curves FIPS 140-only mode does not allow, as nebula-cert does.
func checkFIPS(curve cert.Curve) error {
	if fips140.Enforced() && !curve.FIPSApproved() {
		return fmt.Errorf("use of %s is not allowed in FIPS 140-only mode", curve)
	}
	return nil
}

// checkFlags validates the KMS key flags for curve.
func (f *awsFlags) checkFlags(curve cert.Curve) error {
	switch {
	case isMLDSACurve(curve):
		if *f.mldsaArn == "" {
			return newHelpErrorf("-mldsa-arn is required for curve %s", curveName(curve))
		}
		if *f.arn != "" {
			return newHelpErrorf("-arn is not used for curve %s, use -mldsa-arn", curveName(curve))
		}
	case curve.Hybrid():
		if err := mustFlagString("arn", f.arn); err != nil {
			return err
		}
		if *f.mldsaArn == "" {
			return newHelpErrorf("-mldsa-arn is required for curve %s", curveName(curve))
		}
	default:
		if err := mustFlagString("arn", f.arn); err != nil {
			return err
		}
		if *f.mldsaArn != "" {
			return newHelpErrorf("-mldsa-arn is only valid for hybrid and ML-DSA curves")
		}
	}
	return nil
}

// newKMSClient builds the KMS client the CLI signs with. Tests replace it with a fake.
var newKMSClient = func(config certkms.AWSConfig) (certkms.KMSClient, error) {
	return certkms.NewKMSClient(config)
}

// signer returns the CA public key, as Nebula encodes it, and a signer for the KMS key(s) of curve.
func (f *awsFlags) signer(curve cert.Curve) ([]byte, cert.SignerLambda, error) {
	client, err := newKMSClient(certkms.AWSConfig{
		AssumeRole: *f.assumeRole,
		Profile:    *f.profile,
		Region:     *f.region,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("error creating KMS client: %s", err)
	}

	var cs *certkms.CASigner
	switch {
	case isMLDSACurve(curve):
		cs, err = certkms.MLDSASigner(context.TODO(), client, curve, *f.mldsaArn)
	case curve.Hybrid():
		cs, err = certkms.HybridSigner(context.TODO(), client, curve, *f.arn, *f.mldsaArn)
	case curve == cert.Curve_CURVE25519:
		cs, err = certkms.Ed25519Signer(context.TODO(), client, *f.arn)
	case curve == cert.Curve_P256:
		return p256Signer(client, *f.arn)
	default:
		return nil, nil, fmt.Errorf("invalid curve: %s", curve)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("error creating KMS Signer: %s", err)
	}
	return cs.PublicKey(), cs.CertSignerLambda(), nil
}

func p256Signer(client certkms.KMSClient, arn string) ([]byte, cert.SignerLambda, error) {
	s, err := certkms.Signer(client, arn)
	if err != nil {
		return nil, nil, fmt.Errorf("error creating KMS Signer: %s", err)
	}

	pubkey, ok := s.Public().(*ecdsa.PublicKey)
	if !ok || pubkey.Curve != elliptic.P256() {
		return nil, nil, fmt.Errorf("KMS key type is invalid, expected P256 but got: %T", s.Public())
	}

	// ecdh.Bytes lets us get at the encoded bytes, even though
	// we aren't using ECDH here.
	ePub, err := pubkey.ECDH()
	if err != nil {
		return nil, nil, fmt.Errorf("error while converting ecdsa key: %s", err)
	}
	return ePub.Bytes(), s.CertSignerLambda(), nil
}
