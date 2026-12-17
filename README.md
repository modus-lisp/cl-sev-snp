# cl-sev-snp

Attestation verification in portable Common Lisp, with no FFI: AMD **SEV-SNP** reports,
**Tinfoil** attestation bundles and documents, and **AWS Nitro Enclaves** attestation
documents. It answers "is this remote machine running the code it claims, on genuine
hardware?" without OpenSSL, a Go SDK, or a network call it didn't ask for.

What it verifies:

- **SEV-SNP reports**: the ARK -> ASK -> VCEK certificate chain (RSA-PSS and ECDSA P-384),
  the report signature, and the guest policy (debug, TCB floors).
- **SEV-SNP launch measurements**, recomputed from OVMF, kernel, initrd and command line
  the way QEMU and the AMD-SP compute them (virtee/sev-snp-measure's algorithm).
- **Tinfoil bundles**: the DSSE/sigstore envelope, the Rekor transparency-log entry
  (signed entry timestamp and RFC 6962 inclusion proof), and the binding between the
  enclave's certificate and the SNP report.
- **Tinfoil attestation document v3**: the envelope, the CPU quote, the code provenance,
  and `v3-verify-chain`, which reports which links from your nonce to the container were
  proven and which are left for you to trust.
- **AWS Nitro documents**: COSE_Sign1 / ES384, the certificate chain to the pinned AWS
  root, PCRs, nonce and the attested public key.

## Systems

| system | what | depends on |
|---|---|---|
| `cl-sev-snp` | the verifier core, no I/O | `cram`, `json-simple`, `natrium` |
| `cl-sev-snp/kds` | fetch AMD's KDS chain and a live Tinfoil bundle | `seal/http` |
| `cl-sev-snp/test` | the offline suite, on captured fixtures | |

The dependencies are sibling repos in the modus-lisp org; put them beside this one, as a
`kiln sync` workspace does.

## Quick start

```lisp
(asdf:load-system "cl-sev-snp")

;; an SNP report against AMD's chain (DER octets): (values ok-p failures)
(cl-sev-snp:verify-snp-report (cl-sev-snp:parse-snp-report report-octets) ark ask vcek)

;; a Tinfoil bundle (parsed JSON): (values ok-p checks)
(cl-sev-snp:verify-tinfoil-bundle bundle ark ask)

;; an AWS Nitro document: (values doc ok-p checks)
(cl-sev-snp:verify-nitro-doc cbor-octets :expected-pcr0 pcr0-hex :nonce-hex nonce)

;; live, over the network
(asdf:load-system "cl-sev-snp/kds")
(cl-sev-snp:verify-tinfoil-live)
```

Pin the AMD root out of band; a chain fetched from KDS is only as trusted as the fetch.

## Related

[`snpfw`](https://github.com/modus-lisp/snpfw) is a launch firmware for SEV-SNP guests with a Lean 4 proof about the bytes that run.
It uses this library to work out the launch measurement and check the chip's report.

## Tests

```sh
bin/test          # the offline suite; exits 0 only if every check passes
```

`bin/test` runs `(asdf:test-system "cl-sev-snp")` on `$LISP` (default `sbcl`). It needs
no network: it verifies the captured report, chain, bundle, Rekor entry and Nitro
document in `t/fixtures/`, then tampers with each and checks that verification fails.
It takes a few seconds.

## Conformance

`conformance/` adapts cl-sev-snp to the
[tinfoil-conformance](https://github.com/tinfoilsh/tinfoil-conformance) suite.
`conformance/build.sh [OUT]` builds the adapter as one executable on `$LISP`; the
suite's own harness then runs it over its vectors. That is run by hand, not by `bin/test`.

## License

MIT; see `LICENSE`.
