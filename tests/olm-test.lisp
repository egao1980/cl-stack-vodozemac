(in-package #:cl-stack-vodozemac/tests)

(deftest olm-round-trip
  (with-handles ((alice (make-account))
                 (bob (make-account))
                 (outbound (create-outbound-session alice (account-curve25519-key bob)
                                                    (one-time-key bob))))
    (multiple-value-bind (type message) (olm-encrypt outbound "It's a secret to everybody ✓")
      (ok (= +pre-key-message+ type))
      (let ((info (pre-key-message-info message)))
        (ok (equal (session-id outbound) (getf info :session-id)))
        (ok (equal (account-curve25519-key alice) (getf info :identity-key))))
      (with-handles (((inbound plaintext)
                      (create-inbound-session bob (account-curve25519-key alice) message)))
        (ok (equal "It's a secret to everybody ✓" (text plaintext)))
        (ok (equal (session-id outbound) (session-id inbound)))
        (ok (session-has-received-message-p inbound))
        (ng (session-has-received-message-p outbound))
        (testing "an answer, and then normal messages both ways"
          (ok (= +normal-message+ (olm-encrypt inbound "unsent")))
          (ok (equal "yes" (send inbound outbound "yes")))
          (ok (= +normal-message+ (olm-encrypt outbound "unsent")))
          (dotimes (i 5)
            (ok (equal "ping" (send outbound inbound "ping")))
            (ok (equal "pong" (send inbound outbound "pong")))))))))

(deftest-parametrize olm-plaintext-sizes
    ((size) (0) (1) (15) (16) (255) (256) (257) (100000))
  (with-sessions (alice bob outbound inbound)
    (let ((plaintext (make-array size :element-type '(unsigned-byte 8))))
      (dotimes (i size) (setf (aref plaintext i) (mod (* 7 i) 256)))
      (multiple-value-bind (type message) (olm-encrypt outbound plaintext)
        (ok (equalp plaintext (olm-decrypt inbound type message)))))))

(deftest olm-out-of-order
  (with-sessions (alice bob outbound inbound)
    (let ((messages (loop for i below 5
                          collect (multiple-value-list (olm-encrypt outbound (princ-to-string i))))))
      (ok (equal '("4" "0" "2" "1" "3")
                 (loop for i in '(4 0 2 1 3)
                       collect (text (apply #'olm-decrypt inbound (nth i messages)))))))))

(deftest olm-refusals
  (with-sessions (alice bob outbound inbound)
    (multiple-value-bind (type message) (olm-encrypt outbound "once")
      (testing "a changed message does no harm"
        (fails (olm-decrypt inbound type (changed message (- (length message) 4)))
               'vodozemac-decryption-error :mac)
        (ok (equal "once" (text (olm-decrypt inbound type message)))))
      (testing "a message is decrypted once"
        (fails (olm-decrypt inbound type message)
               'vodozemac-decryption-error :missing-message-key)))
    (testing "not a message"
      (fails (olm-decrypt inbound +normal-message+ "%%") 'vodozemac-message-error :message-format)
      (fails (olm-decrypt inbound +normal-message+ "") 'vodozemac-message-error :message-format)
      (fails (olm-decrypt inbound 2 "AAAA") 'vodozemac-argument-error :argument))
    (testing "too far ahead"
      (loop repeat 2001 do (olm-encrypt outbound "lost"))
      (multiple-value-bind (type message) (olm-encrypt outbound "late")
        (fails (olm-decrypt inbound type message) 'vodozemac-decryption-error :message-gap)))))

(deftest olm-decrypt-restart
  (with-sessions (alice bob outbound inbound)
    (multiple-value-bind (type message) (olm-encrypt outbound "x")
      (olm-decrypt inbound type message)
      (let ((value (handler-bind ((vodozemac-decryption-error
                                    (lambda (condition)
                                      ;; The handle is free for its handler.
                                      (session-id inbound)
                                      (use-value :unreadable condition))))
                     (olm-decrypt inbound type message))))
        (ok (eq :unreadable value))))))

(deftest inbound-session-refusals
  (with-handles ((alice (make-account))
                 (bob (make-account))
                 (carol (make-account))
                 (outbound (create-outbound-session alice (account-curve25519-key bob)
                                                    (one-time-key bob))))
    (let ((message (nth-value 1 (olm-encrypt outbound "hello")))
          (alice-key (account-curve25519-key alice)))
      (fails (create-inbound-session bob (account-curve25519-key carol) message)
             'vodozemac-session-error :mismatched-identity-key)
      (fails (create-inbound-session carol alice-key message)
             'vodozemac-session-error :missing-one-time-key)
      (fails (create-inbound-session bob alice-key (changed message (- (length message) 4)))
             'vodozemac-decryption-error :mac)
      (fails (create-inbound-session bob "foo" message) 'vodozemac-key-error :key-format)
      (fails (create-outbound-session alice alice-key "foo") 'vodozemac-key-error :key-format)
      (testing "none of these used the one-time key up, and success does"
        (ok (= 1 (account-stored-one-time-key-count bob)))
        (close-handle (create-inbound-session bob alice-key message))
        (ok (= 0 (account-stored-one-time-key-count bob)))
        (fails (create-inbound-session bob alice-key message)
               'vodozemac-session-error :missing-one-time-key)))))

(deftest one-time-keys
  (with-handles ((account (make-account)))
    (ok (null (account-one-time-keys account)))
    (ok (= 50 (account-max-one-time-keys account)))
    (ok (= 0 (generate-one-time-keys account 3)))
    (let ((keys (account-one-time-keys account)))
      (ok (equal '("AAAAAAAAAAA" "AAAAAAAAAAE" "AAAAAAAAAAI") (mapcar #'car keys)))
      (ok (= 3 (length (remove-duplicates (mapcar #'cdr keys) :test #'equal))))
      (ok (every (lambda (key) (= 43 (length (cdr key)))) keys)))
    (mark-keys-as-published account)
    (ok (null (account-one-time-keys account)))
    (ok (= 3 (account-stored-one-time-key-count account)))
    (testing "an account stores 5000"
      (ok (= 3 (generate-one-time-keys account 5000)))
      (ok (= 5000 (account-stored-one-time-key-count account)))
      (fails (generate-one-time-keys account 5001) 'vodozemac-argument-error :argument))))

(deftest fallback-keys
  (with-handles ((alice (make-account))
                 (bob (make-account)))
    (ok (null (account-fallback-key bob)))
    (ng (forget-fallback-key bob))
    (ok (null (generate-fallback-key bob)))
    (let ((first-key (cdr (account-fallback-key bob))))
      (testing "a fallback key works more than once"
        (dotimes (i 2)
          (with-handles ((outbound (create-outbound-session alice (account-curve25519-key bob)
                                                            first-key))
                         ((inbound plaintext)
                          (create-inbound-session bob (account-curve25519-key alice)
                                                  (nth-value 1 (olm-encrypt outbound "hi")))))
            (ok (equal "hi" (text plaintext))))))
      (mark-keys-as-published bob)
      (ok (null (account-fallback-key bob)))
      (ok (null (generate-fallback-key bob)))
      (testing "the third drops the first"
        (ok (equal first-key (generate-fallback-key bob))))
      (ok (forget-fallback-key bob))
      (ng (forget-fallback-key bob)))))

(deftest account-signatures
  (with-handles ((account (make-account)))
    (let ((signature (account-sign account "device keys")))
      (ok (eq t (ed25519-verify (account-ed25519-key account) "device keys" signature)))
      (fails (ed25519-verify (account-ed25519-key account) "other keys" signature)
             'vodozemac-verification-error :signature))))
