nebula-cert-kms
===============

This utility lets you create a Nebula CA cert this is backed by a private key in AWS KMS. This allows you to sign certificates without the ability for the private key material to leak.

Supported curves:

- `P256`, using a single `ECC_NIST_P256` KMS key.
- `25519`, using a single `ECC_NIST_EDWARDS25519` KMS key. KMS signs at most 4096 bytes in this mode, which only
  limits certificates with very many groups or networks.
- Hybrid (post-quantum) curves, using two KMS keys: a classical key (`-arn`) and an ML-DSA key (`-mldsa-arn`).
  Hybrid curves require v2 certificates.
  - `Ed25519-MLKEM768-MLDSA65`: `ECC_NIST_EDWARDS25519` + `ML_DSA_65`
  - `P384-MLKEM1024-MLDSA87`: `ECC_NIST_P384` + `ML_DSA_87`
- `MLKEM1024-MLDSA87`, post-quantum with no classical part, using a single `ML_DSA_87` key (`-mldsa-arn` only).
  Requires v2 certificates.

Hybrid CA signatures are RFC 10073 composite signatures. AWS KMS does not accept an ML-DSA context string, so
the ML-DSA message representative (μ) is computed locally and signed with `MessageType=EXTERNAL_MU`, for both
hybrid and pure ML-DSA curves. Every
signature returned by KMS is verified before it is used.

Usage
-----

First, you need to create a new AWS KMS with the following parameters:

- `ECC_NIST_P256` (or `ECC_NIST_EDWARDS25519` with `-curve 25519`)
- `SIGN_VERIFY`

The next step is to self sign a new CA certificate with this key. Example:

    nebula-cert-kms ca \
        -version 1 \
        -out-crt kms-ca.crt \
        -name 'My KMS CA' \
        -region 'us-east-1' \
        -arn 'arn:aws:kms:{... KMS key or alias ARN here ...}'

After you create the CA, you can sign certificates with it. Example:

    nebula-cert-kms sign \
        -ca-crt kms-ca.crt \
        -name 'My Test Host' \
        -networks '192.168.0.1/16' \
        -region 'us-east-1' \
        -arn 'arn:aws:kms:{... KMS key or alias ARN here ...}'

### Hybrid (post-quantum) keys

A hybrid CA uses two KMS keys, both with `SIGN_VERIFY` usage: a classical key and an ML-DSA key. For
`Ed25519-MLKEM768-MLDSA65`, create an `ECC_NIST_EDWARDS25519` key and an `ML_DSA_65` key. Example:

    aws kms create-key --region us-east-1 --key-usage SIGN_VERIFY --key-spec ECC_NIST_EDWARDS25519
    aws kms create-key --region us-east-1 --key-usage SIGN_VERIFY --key-spec ML_DSA_65

Then self sign the CA certificate, passing the classical key with `-arn` and the ML-DSA key with `-mldsa-arn`. Hybrid
curves only support v2 certificates. Example:

    nebula-cert-kms ca \
        -curve Ed25519-MLKEM768-MLDSA65 \
        -out-crt kms-hybrid-ca.crt \
        -name 'My Hybrid KMS CA' \
        -region 'us-east-1' \
        -arn 'arn:aws:kms:{... ECC_NIST_EDWARDS25519 key or alias ARN here ...}' \
        -mldsa-arn 'arn:aws:kms:{... ML_DSA_65 key or alias ARN here ...}'

Sign certificates with the same two keys. The curve is taken from the CA certificate, and only a v2 certificate is
created. The generated host key is a hybrid `X25519MLKEM768` key. Example:

    nebula-cert-kms sign \
        -ca-crt kms-hybrid-ca.crt \
        -name 'My Test Host' \
        -networks '192.168.0.1/16' \
        -region 'us-east-1' \
        -arn 'arn:aws:kms:{... ECC_NIST_EDWARDS25519 key or alias ARN here ...}' \
        -mldsa-arn 'arn:aws:kms:{... ML_DSA_65 key or alias ARN here ...}'

For a pure ML-DSA CA, create one `ML_DSA_87` key and pass it with `-mldsa-arn` alone, to both `ca` and `sign`:

    nebula-cert-kms ca \
        -curve MLKEM1024-MLDSA87 \
        -out-crt kms-pq-ca.crt \
        -name 'My PQ KMS CA' \
        -region 'us-east-1' \
        -mldsa-arn 'arn:aws:kms:{... ML_DSA_87 key or alias ARN here ...}'

Usage as a Library
------------------

A `certkms` package is provided which gives you a way to create a `cert.SignerLambda` that you can pass to `(cert.Certificate).SignWith` to sign certificates using the KMS key. For hybrid curves, use `certkms.HybridSigner` (or `certkms.BasicHybridSigner`), for pure ML-DSA curves `certkms.MLDSASigner`, and for 25519 `certkms.Ed25519Signer`; all return a `CASigner`, which also provides the CA public key as Nebula encodes it.

Testing
-------

`go test ./...` uses an in-memory fake KMS. To also test against AWS KMS, set the ARNs of test keys. Curves whose keys are not set are skipped. The tests sign with these keys, so do not use the keys of a real CA. Example:

    AWS_PROFILE=my-profile \
    AWS_REGION=us-east-1 \
    NEBULA_TEST_KMS_P256_ARN='arn:aws:kms:{... ECC_NIST_P256 key ...}' \
    NEBULA_TEST_KMS_ED25519_ARN='arn:aws:kms:{... ECC_NIST_EDWARDS25519 key ...}' \
    NEBULA_TEST_KMS_P384_ARN='arn:aws:kms:{... ECC_NIST_P384 key ...}' \
    NEBULA_TEST_KMS_MLDSA65_ARN='arn:aws:kms:{... ML_DSA_65 key ...}' \
    NEBULA_TEST_KMS_MLDSA87_ARN='arn:aws:kms:{... ML_DSA_87 key ...}' \
    go test -count=1 -v -run Test_signCurvesKMS .
