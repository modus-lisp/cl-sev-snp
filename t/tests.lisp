;;;; t/tests.lisp -- cl-sev-snp's offline suite: captured SNP report, AMD chain, Tinfoil
;;;; bundle, Rekor entry and AWS Nitro document, each verified genuine and then tampered.
;;;;
;;;; Loaded by the cl-sev-snp/test system; bin/test runs it.  Each CHECK registers a test
;;;; when the file loads, and RUN runs them in order and signals an error if any failed
;;;; (test-op ignores what PERFORM returns).

(defpackage :cl-sev-snp-tests (:use :cl :cl-sev-snp) (:export #:run))
(in-package :cl-sev-snp-tests)
(defparameter *root* (asdf:system-source-directory "cl-sev-snp"))
(defparameter *fx* (merge-pathnames "t/fixtures/" *root*))
(defun fx (name) (with-open-file (s (merge-pathnames name *fx*) :element-type '(unsigned-byte 8))
                   (let ((v (make-array (file-length s) :element-type '(unsigned-byte 8)))) (read-sequence v s) v)))
(defun fx-json () (with-open-file (s (merge-pathnames "atc.json" *fx*)) (json-simple:parse s)))
(defun copy-obj (o) (cond ((hash-table-p o) (let ((h (make-hash-table :test 'equal)))
                                             (maphash (lambda (k v) (setf (gethash k h) (copy-obj v))) o) h))
                          ((vectorp o) (map 'vector #'copy-obj o)) (t o)))
(defun flip (v i) (let ((c (copy-seq v))) (setf (aref c i) (logxor 1 (aref c i))) c))

(defun fx-pem-certs ()
  "Each PEM certificate block in t/fixtures/chain-Genoa.pem, as a string (ASK then ARK)."
  (let* ((text (map 'string #'code-char (fx "chain-Genoa.pem")))
         (end "-----END CERTIFICATE-----")
         (out '()) (start 0))
    (loop for p = (search "-----BEGIN CERTIFICATE-----" text :start2 start)
          while p
          do (let ((e (+ (search end text :start2 p) (length end))))
               (push (subseq text p e) out)
               (setf start e)))
    (nreverse out)))

(defvar *tests* '() "(name . thunk), newest first; CHECK adds one as the file loads.")
(defmacro check (name form)
  `(let ((entry (cons ,name (lambda () ,form))))
     (setf *tests* (cons entry (remove ,name *tests* :key #'car :test #'string=)))))

(defun report-bytes () (fx "report.bin"))
(defun verify-report (rep &key (vcek (fx "vcek.der")))
  (values (verify-snp-report (parse-snp-report rep) (fx "ark.der") (fx "ask.der") vcek :now (- (get-universal-time) 2208988800))))
(defun bundle-ok (b) (verify-tinfoil-bundle b (fx "ark.der") (fx "ask.der")))

;; --- SNP report ---
(check "genuine SNP report verifies" (verify-report (report-bytes)))
(check "report measurement tamper fails" (not (verify-report (flip (report-bytes) #x90))))
(check "report_data tamper fails" (not (verify-report (flip (report-bytes) #x50))))
(check "chip_id tamper fails" (not (verify-report (flip (report-bytes) #x1a0))))
(check "signature tamper fails" (not (verify-report (flip (report-bytes) #x2a0))))
(check "wrong VCEK fails" (not (verify-report (report-bytes) :vcek (fx "ask.der"))))
(check "debug policy flagged" (let ((r (parse-snp-report (report-bytes)))) (setf (cl-sev-snp::snp-report-policy r) (logior (cl-sev-snp::snp-report-policy r) (ash 1 19)))
                                 (member "policy: debugging is enabled" (cl-sev-snp::%check-binding r (parse-certificate (fx "vcek.der"))) :test #'string=)))

;; A microcode SPL of 128 or more, as Milan's have, is two octets in the VCEK.
(check "TCB extension integers are big-endian"
       (and (= 213 (cl-sev-snp::%der-int-value #(#x02 #x02 #x00 #xD5)))
            (= 23 (cl-sev-snp::%der-int-value #(#x02 #x01 #x17)))))

;; --- Tinfoil bundle ---
(check "genuine bundle verifies" (bundle-ok (fx-json)))
(check "enclaveCert swap fails"
       (let ((b (copy-obj (fx-json)))
             (ark-pem (second (fx-pem-certs))))
         (setf (gethash "enclaveCert" b) ark-pem)
         (not (bundle-ok b))))
(check "digest tamper fails" (let ((b (copy-obj (fx-json)))) (setf (gethash "digest" b) (format nil "00~a" (subseq (gethash "digest" b) 2))) (not (bundle-ok b))))
(check "DSSE payload tamper fails" (let* ((b (copy-obj (fx-json))) (env (gethash "dsseEnvelope" (gethash "sigstoreBundle" b)))
                                          (p (cl-sev-snp::base64-decode (gethash "payload" env))))
                                     (setf (aref p 30) (logxor 1 (aref p 30)))
                                     (setf (gethash "payload" env) (cl-sev-snp::base64-encode p))
                                     (not (bundle-ok b))))

;; --- Rekor tlogEntries ---
(defun tlog-entry (b) (first (coerce (%json-get-t b "sigstoreBundle" "verificationMaterial" "tlogEntries") 'list)))
(defun %json-get-t (obj &rest keys)
  (let ((cur obj))
    (dolist (k keys cur)
      (setf cur (if (hash-table-p cur) (gethash k cur) (aref cur k))))))
(defun payload-of (b) (cl-sev-snp::base64-decode (gethash "payload" (gethash "dsseEnvelope" (gethash "sigstoreBundle" b)))))
(defun rekor-ok (b &optional (entry (tlog-entry b)))
  (values (cl-sev-snp:verify-rekor-entry entry (payload-of b))))
(check "genuine Rekor entry verifies" (rekor-ok (fx-json)))
(check "Rekor body tamper fails (SET/body)"
       (let* ((b (copy-obj (fx-json))) (e (tlog-entry b)) (body (cl-sev-snp::base64-decode (gethash "canonicalizedBody" e))))
         (setf (aref body 40) (logxor 1 (aref body 40)))
         (setf (gethash "canonicalizedBody" e) (cl-sev-snp::base64-encode body))
         (not (rekor-ok b e))))
(check "inclusion proof hash tamper fails"
       (let* ((b (copy-obj (fx-json))) (ip (gethash "inclusionProof" (tlog-entry b)))
              (h (cl-sev-snp::base64-decode (aref (gethash "hashes" ip) 0))))
         (setf (aref h 0) (logxor 1 (aref h 0)))
         (setf (aref (gethash "hashes" ip) 0) (cl-sev-snp::base64-encode h))
         (not (rekor-ok b))))
(check "SET tamper fails"
       (let* ((b (copy-obj (fx-json))) (e (tlog-entry b))
              (s (cl-sev-snp::base64-decode (gethash "signedEntryTimestamp" (gethash "inclusionPromise" e)))))
         (setf (aref s 10) (logxor 1 (aref s 10)))
         (setf (gethash "signedEntryTimestamp" (gethash "inclusionPromise" e)) (cl-sev-snp::base64-encode s))
         (not (rekor-ok b e))))
(check "DSSE payload tamper fails Rekor body binding"
       (let* ((b (copy-obj (fx-json))) (p (payload-of b)))
         (setf (aref p 30) (logxor 1 (aref p 30)))
         (not (values (cl-sev-snp:verify-rekor-entry (tlog-entry b) p)))))

;; --- AWS Nitro attestation document (COSE_Sign1 / ES384) ---
(defparameter *nitro-pcr0* "ce17622417e97857c605a26bf56986e468fbfc9d3b43781689ee32002ff44f2a1afd7b51f44db67e955df00a8148b4a9")
(defparameter *nitro-nonce* "c310da41c885587982e0d1e60ccbe489")
;; nitro.cbor is a LIVE capture, and an AWS Nitro enclave leaf certificate is only valid for a
;; few hours (this one: 2026-10-12 01:36:34Z .. 04:36:37Z).  Verifying it against the wall clock
;; therefore starts failing the moment the capture ages out, which says nothing about the code.
;; Pin NOW inside the leaf's window so the suite tests the verifier, not the calendar.
(defparameter *nitro-now* 1791770000 "2026-10-12 01:53:20Z, inside the fixture leaf's validity.")
(defun nitro-ok (raw &key (pcr0 *nitro-pcr0*) (nonce *nitro-nonce*) (now *nitro-now*))
  "Primary value is the OK flag (so (not (nitro-ok ...)) reads naturally)."
  (multiple-value-bind (doc ok) (verify-nitro-doc raw :expected-pcr0 pcr0 :nonce-hex nonce :now now)
    (values ok doc)))

(check "genuine Nitro document verifies"
       (multiple-value-bind (ok doc) (nitro-ok (fx "nitro.cbor")) (and ok doc)))
(check "Nitro PCR0 tamper fails"
       (not (nitro-ok (fx "nitro.cbor") :pcr0 (concatenate 'string "00" (subseq *nitro-pcr0* 2)))))
(check "Nitro nonce mismatch fails"
       (not (nitro-ok (fx "nitro.cbor") :nonce "00000000000000000000000000000000")))
(check "Nitro signature tamper fails"
       (not (nitro-ok (flip (fx "nitro.cbor") (- (length (fx "nitro.cbor")) 1)))))
(check "Nitro document carries the attested public_key"
       (multiple-value-bind (ok doc) (nitro-ok (fx "nitro.cbor"))
         (and ok (= (length (nitro-doc-public-key doc)) 32))))
(check "Nitro chain terminates at the pinned AWS root"
       (multiple-value-bind (ok doc) (nitro-ok (fx "nitro.cbor"))
         (and ok (equalp (sha256 (cert-der (first (nitro-doc-cabundle doc))))
                         (sha256 (cert-der (nitro-root-certificate)))))))
;; the validity window is still enforced — just not against the wall clock
(check "Nitro leaf outside its validity window fails"
       (not (nitro-ok (fx "nitro.cbor") :now (+ *nitro-now* (* 400 24 3600)))))

(defun run ()
  (let ((fails 0) (tests (reverse *tests*)))
    (dolist (test tests)
      (let ((ok (handler-case (and (funcall (cdr test)) t) (error () nil))))
        (format t "~:[FAIL~;PASS~] ~a~%" ok (car test))
        (unless ok (incf fails))))
    (format t "~%~d/~d passed~%" (- (length tests) fails) (length tests))
    (when (plusp fails) (error "cl-sev-snp: ~d of ~d checks failed" fails (length tests)))
    t))
