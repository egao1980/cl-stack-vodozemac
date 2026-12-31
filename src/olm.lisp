(in-package #:cl-stack-vodozemac)

;;; Olm: the account of a device and its sessions with single other devices. Only
;;; version 1 of Olm, the one of m.olm.v1.curve25519-aes-sha2.

;;; --- the account

(defun make-account ()
  "A new account with fresh long-term keys and no one-time keys."
  (call-for-handle 'make-account 'account #'%account-new))

(defun account-ed25519-key (account)
  "The public key that verifies the signatures of ACCOUNT, the fingerprint of the device."
  (handle-text 'account-ed25519-key account 'account #'%account-ed25519-key))

(defun account-curve25519-key (account)
  "The public identity key of ACCOUNT, with which others make sessions."
  (handle-text 'account-curve25519-key account 'account #'%account-curve25519-key))

(defun account-sign (account message)
  "The signature, a string, of MESSAGE, a string or octets, by the Ed25519 key of ACCOUNT."
  (check-data 'account-sign "the message" message)
  (with-inputs (((data data-length) message))
    (handle-text 'account-sign account 'account
                 (lambda (pointer out capacity length)
                   (%account-sign pointer data data-length out capacity length)))))

(defun account-max-one-time-keys (account)
  "How many one-time keys to have published at once, at most."
  (handle-number 'account-max-one-time-keys account 'account
                 #'%account-max-one-time-keys :size))

(defun account-stored-one-time-key-count (account)
  "How many one-time keys ACCOUNT can still answer to, published or not."
  (handle-number 'account-stored-one-time-key-count account 'account
                 #'%account-stored-one-time-keys :size))

(defun generate-one-time-keys (account count)
  "Add COUNT one-time keys, 5000 at most, to ACCOUNT. Returns how many old ones were
dropped to make room, usually 0. Publish ACCOUNT-ONE-TIME-KEYS, then call
MARK-KEYS-AS-PUBLISHED."
  (check-number 'generate-one-time-keys "the count" count 5000)
  (handle-number 'generate-one-time-keys account 'account
                 (lambda (pointer dropped)
                   (%account-generate-one-time-keys pointer count dropped))
                 :size))

(defun split-key-records (text)
  "The alist of the (id . key) records of 11 and 43 characters in TEXT."
  (loop for start from 0 below (length text) by 54
        collect (cons (subseq text start (+ start 11))
                      (subseq text (+ start 11) (+ start 54)))))

(defun account-one-time-keys (account)
  "The one-time keys of ACCOUNT that are not marked as published, an alist of key ids and
public keys, both strings, oldest first."
  (split-key-records (handle-text 'account-one-time-keys account 'account
                                  #'%account-one-time-keys)))

(defun generate-fallback-key (account)
  "Give ACCOUNT a new fallback key, for when the one-time keys have run out. The one before
it is kept until the next, or until FORGET-FALLBACK-KEY. Returns the public key that was
dropped, or NIL."
  (let ((dropped (handle-text 'generate-fallback-key account 'account
                              #'%account-generate-fallback-key)))
    (and (plusp (length dropped)) dropped)))

(defun account-fallback-key (account)
  "The fallback key of ACCOUNT, a cons of key id and public key, or NIL when there is none
that is not marked as published."
  (first (split-key-records (handle-text 'account-fallback-key account 'account
                                         #'%account-fallback-key))))

(defun forget-fallback-key (account)
  "Drop the previous fallback key of ACCOUNT. T, or NIL when there was none."
  (plusp (handle-number 'forget-fallback-key account 'account
                        #'%account-forget-fallback-key :uint32)))

(defun mark-keys-as-published (account)
  "The one-time keys and the fallback key of ACCOUNT are on the server now: do not list
them again. Returns ACCOUNT."
  (check-status 'mark-keys-as-published
                (with-pointer (pointer account account 'mark-keys-as-published)
                  (%account-mark-keys-as-published pointer)))
  account)

;;; --- sessions

(defun create-outbound-session (account identity-key one-time-key)
  "A new OLM-SESSION from ACCOUNT to the device with the Curve25519 IDENTITY-KEY, by one of
its one-time keys or its fallback key. Verify the signature of that key first."
  (check-text 'create-outbound-session "the identity key" identity-key)
  (check-text 'create-outbound-session "the one-time key" one-time-key)
  (with-inputs (((identity identity-length) identity-key)
                ((one-time one-time-length) one-time-key))
    (call-for-handle 'create-outbound-session 'olm-session
                     (lambda (new)
                       (with-pointer (pointer account account 'create-outbound-session)
                         (%account-outbound-session pointer identity identity-length
                                                    one-time one-time-length new))))))

(defun create-inbound-session (account identity-key message)
  "The other end of a session: from the pre-key MESSAGE, a string, that the device with the
Curve25519 IDENTITY-KEY sent. Returns the OLM-SESSION and the plaintext of MESSAGE, which
is decrypted by this and cannot be again. ACCOUNT forgets the one-time key, also when
MESSAGE is another encoding of the one that was sent; the two ends can then have different
session ids."
  (check-text 'create-inbound-session "the identity key" identity-key)
  (check-text 'create-inbound-session "the message" message)
  (cffi:with-foreign-object (new :pointer)
    (with-inputs (((identity identity-length) identity-key)
                  ((data data-length) message))
      (multiple-value-bind (status plaintext)
          (with-pointer (pointer account account 'create-inbound-session)
            (call-for-octets (lambda (out capacity length)
                               (%account-inbound-session pointer identity identity-length
                                                         data data-length new
                                                         out capacity length))
                             :size data-length))
        (check-status 'create-inbound-session status :decrypting t)
        (values (own 'olm-session (cffi:mem-ref new :pointer)) plaintext)))))

(defgeneric session-id (session)
  (:documentation "The id of SESSION, a string: the same at both ends.")
  (:method ((session olm-session))
    (handle-text 'session-id session 'olm-session #'%session-id))
  (:method ((session group-session))
    (handle-text 'session-id session 'group-session #'%group-session-id))
  (:method ((session inbound-group-session))
    (handle-text 'session-id session 'inbound-group-session #'%inbound-group-session-id)))

(defun session-has-received-message-p (session)
  "True once the OLM-SESSION SESSION has decrypted a message: from then on it sends normal
messages, not pre-key messages."
  (plusp (handle-number 'session-has-received-message-p session 'olm-session
                        #'%session-has-received-message :uint32)))

;;; --- messages

(defconstant +pre-key-message+ 0
  "The type of an Olm message that can start a session, as Matrix writes it.")

(defconstant +normal-message+ 1
  "The type of an Olm message of an established session, as Matrix writes it.")

(defun message-size-bound (value)
  "A buffer that is large enough for a message with VALUE in it."
  (+ 410 (* 4 (ceiling (if (stringp value) (encoding-protocol:utf-8-length value) (length value))
                       3))))

(defun olm-encrypt (session plaintext)
  "Encrypt PLAINTEXT, a string or octets, with the OLM-SESSION SESSION. Returns the type,
+PRE-KEY-MESSAGE+ or +NORMAL-MESSAGE+, and the message, a string: the \"type\" and the
\"body\" of Matrix."
  (check-data 'olm-encrypt "the plaintext" plaintext)
  (cffi:with-foreign-object (type :uint32)
    (with-inputs (((data data-length) plaintext))
      (multiple-value-bind (status octets)
          (with-pointer (pointer session olm-session 'olm-encrypt)
            (call-for-octets (lambda (out capacity length)
                               (%session-encrypt pointer data data-length type
                                                 out capacity length))
                             :size (message-size-bound plaintext)))
        (check-status 'olm-encrypt status)
        (values (cffi:mem-ref type :uint32) (octets-text octets))))))

(defun olm-decrypt (session type message)
  "The plaintext, octets, of MESSAGE, a string, of TYPE, +PRE-KEY-MESSAGE+ or
+NORMAL-MESSAGE+. A message is decrypted once: its key is gone afterwards. One message has
several encodings, so do not look for a replay by comparing MESSAGE. A failure leaves
SESSION as it was.

A VODOZEMAC-DECRYPTION-ERROR offers the restart USE-VALUE, to return a placeholder. Anybody
can cause that error with a forged MESSAGE: what the restart returns is not from the other
device, and must not look like it."
  (check-text 'olm-decrypt "the message" message)
  (check-number 'olm-decrypt "the type" type +normal-message+)
  (with-inputs (((data data-length) message))
    (multiple-value-bind (status plaintext)
        (with-pointer (pointer session olm-session 'olm-decrypt)
          (call-for-octets (lambda (out capacity length)
                             (%session-decrypt pointer type data data-length
                                               out capacity length))
                           :size data-length))
      (decrypted 'olm-decrypt status (lambda () plaintext)))))

(defun pre-key-message-info (message)
  "What the pre-key MESSAGE, a string, says in the clear, a plist of strings: :SESSION-ID,
to find a session that exists already, :IDENTITY-KEY of the sender, :ONE-TIME-KEY and
:BASE-KEY. Nothing of it is authenticated, and a key has more than one encoding: MESSAGE can
be from a device whose key is not STRING= to :IDENTITY-KEY."
  (check-text 'pre-key-message-info "the message" message)
  (with-inputs (((data data-length) message))
    (let ((text (octets-text (octets-from ('pre-key-message-info) (out capacity length)
                                          (%pre-key-message-info data data-length out capacity length)))))
      (loop for key in '(:session-id :identity-key :one-time-key :base-key)
            for start from 0 by 43
            collect key
            collect (subseq text start (+ start 43))))))
