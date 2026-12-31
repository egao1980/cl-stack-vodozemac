(in-package #:cl-stack-vodozemac)

;;; Single keys, without an account: cross-signing keys and the like. A secret is
;;; 32 octets, which the caller owns and wipes.

(defun generate-ed25519-secret ()
  "32 fresh random octets, the secret of an Ed25519 signing key. Wipe them after use."
  (octets-from ('generate-ed25519-secret) (out capacity length)
    (%ed25519-generate out capacity length)))

(defun ed25519-public-key (secret)
  "The public key, a string, of the Ed25519 SECRET."
  (check-secret 'ed25519-public-key "the secret" secret 32)
  (with-inputs (((key key-length) secret))
    (octets-text (octets-from ('ed25519-public-key) (out capacity length)
                   (%ed25519-public-key key key-length out capacity length)))))

(defun ed25519-sign (secret message)
  "The signature, a string, of MESSAGE, a string or octets, by the Ed25519 SECRET."
  (check-secret 'ed25519-sign "the secret" secret 32)
  (check-data 'ed25519-sign "the message" message)
  (with-inputs (((key key-length) secret)
                ((data data-length) message))
    (octets-text (octets-from ('ed25519-sign) (out capacity length)
                   (%ed25519-sign key key-length data data-length out capacity length)))))

(defun ed25519-verify (public-key message signature)
  "T when SIGNATURE is the signature of MESSAGE by the Ed25519 PUBLIC-KEY. Otherwise a
VODOZEMAC-VERIFICATION-ERROR; never NIL, so that a check cannot be forgotten."
  (check-text 'ed25519-verify "the public key" public-key)
  (check-data 'ed25519-verify "the message" message)
  (check-text 'ed25519-verify "the signature" signature)
  (with-inputs (((key key-length) public-key)
                ((data data-length) message)
                ((text text-length) signature))
    (check-status 'ed25519-verify
                  (%ed25519-verify key key-length data data-length text text-length))
    t))

(defun generate-curve25519-secret ()
  "32 fresh random octets, the secret of a Curve25519 key. Wipe them after use."
  (octets-from ('generate-curve25519-secret) (out capacity length)
    (%curve25519-generate out capacity length)))

(defun curve25519-public-key (secret)
  "The public key, a string, of the Curve25519 SECRET."
  (check-secret 'curve25519-public-key "the secret" secret 32)
  (with-inputs (((key key-length) secret))
    (octets-text (octets-from ('curve25519-public-key) (out capacity length)
                   (%curve25519-public-key key key-length out capacity length)))))

(defun curve25519-shared-secret (secret public-key)
  "The 32 octets that SECRET shares with the owner of PUBLIC-KEY. Hash them before use as
a key, and wipe them."
  (check-secret 'curve25519-shared-secret "the secret" secret 32)
  (check-text 'curve25519-shared-secret "the public key" public-key)
  (with-inputs (((key key-length) secret)
                ((their-key their-length) public-key))
    (octets-from ('curve25519-shared-secret) (out capacity length)
      (%curve25519-diffie-hellman key key-length their-key their-length
                                  out capacity length))))
