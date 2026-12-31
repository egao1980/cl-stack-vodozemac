(defpackage #:cl-stack-vodozemac
  (:use #:cl)
  (:documentation "Olm, Megolm and SAS, the cryptography of Matrix end-to-end encryption: a
binding of the Rust library vodozemac.

What goes on the wire is a string of unpadded base64, as Matrix writes it: public
keys, signatures, messages, session ids, pickles. What is secret is a vector of
octets: seeds, session keys, pickle keys, plaintexts. A plaintext to encrypt may be
a string; it is sent as UTF-8. No condition and no printed object shows a secret. A
backtrace can: a debugger prints the arguments of the frames.

The objects that hold keys are native: close them with CLOSE-HANDLE or
WITH-HANDLES. They may be used from several threads.")
  (:export
   ;; handles
   #:handle
   #:close-handle
   #:handle-open-p
   #:with-handles
   #:vodozemac-version
   ;; octets
   #:octets
   #:wipe-octets
   #:with-wiped-octets
   ;; conditions
   #:vodozemac-error
   #:vodozemac-error-operation
   #:vodozemac-error-code
   #:vodozemac-closed-error
   #:vodozemac-argument-error
   #:vodozemac-argument-error-detail
   #:vodozemac-key-error
   #:vodozemac-message-error
   #:vodozemac-verification-error
   #:vodozemac-decryption-error
   #:vodozemac-session-error
   #:vodozemac-pickle-error
   #:vodozemac-internal-error
   ;; keys
   #:generate-ed25519-secret
   #:ed25519-public-key
   #:ed25519-sign
   #:ed25519-verify
   #:generate-curve25519-secret
   #:curve25519-public-key
   #:curve25519-shared-secret
   ;; Olm
   #:account
   #:make-account
   #:account-ed25519-key
   #:account-curve25519-key
   #:account-sign
   #:account-max-one-time-keys
   #:account-stored-one-time-key-count
   #:generate-one-time-keys
   #:account-one-time-keys
   #:generate-fallback-key
   #:account-fallback-key
   #:forget-fallback-key
   #:mark-keys-as-published
   #:olm-session
   #:create-outbound-session
   #:create-inbound-session
   #:session-id
   #:session-has-received-message-p
   #:+pre-key-message+
   #:+normal-message+
   #:olm-encrypt
   #:olm-decrypt
   #:pre-key-message-info
   ;; Megolm
   #:group-session
   #:make-group-session
   #:group-session-message-index
   #:group-session-key
   #:group-encrypt
   #:inbound-group-session
   #:make-inbound-group-session
   #:import-inbound-group-session
   #:group-decrypt
   #:first-known-index
   #:advance-inbound-group-session
   #:export-inbound-group-session
   #:compare-inbound-group-sessions
   #:merge-inbound-group-sessions
   ;; pickles
   #:pickle
   #:unpickle
   #:pickle-libolm
   ;; SAS
   #:sas
   #:make-sas
   #:sas-public-key
   #:establish-sas
   #:established-sas
   #:sas-our-public-key
   #:sas-their-public-key
   #:sas-bytes
   #:sas-emoji-indices
   #:sas-decimals
   #:sas-mac
   #:verify-sas-mac))
