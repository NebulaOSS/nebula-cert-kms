package main

import (
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nebulaoss/nebula-cert-kms/certkms"
	"github.com/nebulaoss/nebula-cert-kms/certkms/kmstest"
	"github.com/stretchr/testify/require"
)

// useFakeKMS makes the CLI sign with an in-memory fake KMS for the rest of the test. It holds one key of each spec
// the CLI uses, named after it: "p256", "ed25519", "p384", "mldsa65" and "mldsa87".
func useFakeKMS(t *testing.T) *kmstest.Client {
	t.Helper()
	client := kmstest.New()
	for arn, spec := range map[string]types.KeySpec{
		"p256":    types.KeySpecEccNistP256,
		"ed25519": types.KeySpecEccNistEdwards25519,
		"p384":    types.KeySpecEccNistP384,
		"mldsa65": types.KeySpecMlDsa65,
		"mldsa87": types.KeySpecMlDsa87,
	} {
		_, err := client.GenerateKey(arn, spec)
		require.NoError(t, err)
	}

	orig := newKMSClient
	newKMSClient = func(certkms.AWSConfig) (certkms.KMSClient, error) { return client, nil }
	t.Cleanup(func() { newKMSClient = orig })
	return client
}

// kmsTestKeys maps the key names useFakeKMS uses to the environment variables that hold the ARNs of real KMS keys of
// the same spec. Tests sign with these keys, so they must not be keys of a CA in use.
var kmsTestKeys = map[string]string{
	"p256":    "NEBULA_TEST_KMS_P256_ARN",
	"ed25519": "NEBULA_TEST_KMS_ED25519_ARN",
	"p384":    "NEBULA_TEST_KMS_P384_ARN",
	"mldsa65": "NEBULA_TEST_KMS_MLDSA65_ARN",
	"mldsa87": "NEBULA_TEST_KMS_MLDSA87_ARN",
}

// realKMSKey returns the ARN of the real KMS key for name, or skips the test if it is not set.
func realKMSKey(t *testing.T, name string) string {
	t.Helper()
	env, ok := kmsTestKeys[name]
	require.True(t, ok, "unknown test key %s", name)
	arn := os.Getenv(env)
	if arn == "" {
		t.Skipf("%s is not set", env)
	}
	return arn
}
