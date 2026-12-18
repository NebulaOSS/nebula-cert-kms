package main

import (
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
