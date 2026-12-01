;;;; cl-sev-snp.asd -- AMD SEV-SNP report and Tinfoil attestation verification.
;;;;
;;;; :cl-sev-snp        pure Common Lisp (depends only on cram for gzip, json-simple
;;;;                    for the bundle and natrium for SHA-2), no FFI.
;;;; :cl-sev-snp/kds    optional network layer (AMD KDS chain, Tinfoil bundle fetch) via
;;;;                    seal/http (pure CL, no FFI). Kept separate so the verifier core
;;;;                    stays dependency-free.

(asdf:defsystem :cl-sev-snp
  :description "SEV-SNP attestation verification: ARK/ASK/VCEK chain, report signature, Tinfoil bundle (DSSE/sigstore), pure CL."
  :license "MIT"
  :depends-on (:cram :json-simple :natrium)
  :serial t
  :components ((:module "src"
                :components ((:file "package")
                             (:file "hash")
                             (:file "encoding")
                             (:file "der")
                             (:file "rsa")
                             (:file "ec")
                             (:file "snp")
                             (:file "nitro")
                             (:file "tinfoil")
                             (:file "rekor")
                             (:file "v3")
                             (:file "v3-quote")
                             (:file "v3-provenance")
                             (:file "snp-measure")
                             (:file "v3-policy"))))
  :in-order-to ((asdf:test-op (asdf:test-op :cl-sev-snp/test))))

(asdf:defsystem :cl-sev-snp/kds
  :description "Network fetch for cl-sev-snp: AMD KDS certificate chain and Tinfoil attestation bundle (seal/http, pure CL)."
  :license "MIT"
  :depends-on (:cl-sev-snp :seal/http)
  :serial t
  :components ((:module "src" :components ((:file "kds")))))

(asdf:defsystem :cl-sev-snp/test
  :description "Tests for cl-sev-snp against a captured Tinfoil bundle and AMD KDS chain."
  :license "MIT"
  :depends-on (:cl-sev-snp)
  :serial t
  :components ((:module "t" :components ((:file "tests"))))
  ;; RUN signals an error on a failure: test-op ignores what PERFORM returns.
  :perform (asdf:test-op (o c) (uiop:symbol-call :cl-sev-snp-tests :run)))
