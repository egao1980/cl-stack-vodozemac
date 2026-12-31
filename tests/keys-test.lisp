(in-package #:cl-stack-vodozemac/tests)

(deftest the-library-is-the-pinned-one
  (let ((package-version (asdf:component-version (asdf:find-system "cl-stack-vodozemac"))))
    (ok (eql 0 (search (vodozemac-version) package-version)))))

(defun base64 (hex)
  "The unpadded base64 of the octets in HEX."
  (string-right-trim "=" (encoding-protocol:encode (decode-base16 hex) :encoding :base64)))

;; RFC 8032, 7.1, tests 1 to 3.
(deftest-parametrize ed25519-known-answers
    ((secret public message signature)
     ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
      ""
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
     ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
      "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
      "72"
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
     ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
      "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
      "af82"
      "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"))
  (let ((secret (decode-base16 secret))
        (message (decode-base16 message)))
    (ok (equal (base64 public) (ed25519-public-key secret)))
    (ok (equal (base64 signature) (ed25519-sign secret message)))
    (ok (eq t (ed25519-verify (base64 public) message (base64 signature))))))

;; RFC 7748, 6.1.
(deftest curve25519-known-answer
  (let ((alice (decode-base16 "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
        (bob (decode-base16 "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
        (shared (decode-base16 "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")))
    (ok (equal (base64 "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
               (curve25519-public-key alice)))
    (ok (equalp shared (curve25519-shared-secret alice (curve25519-public-key bob))))
    (ok (equalp shared (curve25519-shared-secret bob (curve25519-public-key alice))))))

;; The rows of vodozemac's own tests, src/types/ed25519.rs.
(deftest-parametrize public-keys-as-text
    ((key code) :ids ("unpadded" "padded" "short" "too-long" "too-short" "not-base64" "empty")
     ("b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb28" :signature)
     ("b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb28=" :signature)
     ("foo" :key-format)
     ("b29vb29vb29vb29vb29vb29vb29vb29vb29vb29vb288" :key-format)
     ("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==" :key-format)
     ("b29v b29v!" :key-format)
     ("" :key-format))
  ;; A valid key gets as far as the signature, which is a wrong one.
  (let ((signature (ed25519-sign (filled 32 1) "x")))
    (ok (eq code (code-of (lambda () (ed25519-verify key "x" signature)))))))

(deftest signatures
  (with-wiped-octets ((secret (generate-ed25519-secret)))
    (let* ((public (ed25519-public-key secret))
           (signature (ed25519-sign secret "grüße")))
      (ok (eq t (ed25519-verify public "grüße" signature)))
      (ok (eq t (ed25519-verify public (encode-utf-8 "grüße") signature)))
      (fails (ed25519-verify public "grusse" signature) 'vodozemac-verification-error :signature)
      (fails (ed25519-verify public "grüße" (changed signature 4))
             'vodozemac-verification-error :signature)
      (fails (ed25519-verify public "grüße" "foo") 'vodozemac-message-error :message-format))))

(deftest unsafe-curve-key
  ;; The point of order one: the shared secret would be zero.
  (fails (curve25519-shared-secret (generate-curve25519-secret) (base64 (format nil "~64,'0D" 0)))
         'vodozemac-key-error :non-contributory-key))

(deftest generated-secrets-differ
  (ok (= 32 (length (generate-ed25519-secret)) (length (generate-curve25519-secret))))
  (ng (equalp (generate-ed25519-secret) (generate-ed25519-secret))))
