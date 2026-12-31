(in-package #:cl-stack-vodozemac/tests)

;;; What the Python package vodozemac made (tests/parity/python.tsv, by peer.py there).
;;; The other direction and SAS need both sides alive: cl-stack-vodozemac/parity.

(defun python-values (name)
  "The value lists of NAME in the fixture, in the order of the file."
  (with-open-file (stream (asdf:system-relative-pathname "cl-stack-vodozemac"
                                                         "tests/parity/python.tsv"))
    (loop for line = (read-line stream nil)
          while line
          for fields = (uiop:split-string (string-right-trim '(#\Return) line)
                                          :separator '(#\Tab))
          when (equal name (first fields))
            collect (rest fields))))

(defun python-value (name)
  "The first value of NAME."
  (first (first (python-values name))))

(defparameter *python-pickle-key*
  (coerce (loop for i below 32 collect i) '(vector (unsigned-byte 8)))
  "PICKLE_KEY of peer.py.")

(defun python-pickle (kind name)
  (unpickle kind (python-value name) *python-pickle-key*))

(deftest python-account
  (with-handles ((bob (python-pickle :account "bob-account")))
    (ok (equal (python-value "bob-ed25519") (account-ed25519-key bob)))
    (ok (equal (python-value "bob-curve25519") (account-curve25519-key bob)))
    (ok (equal (python-value "bob-signature") (account-sign bob "signed by Python ✓")))
    (ok (equal (python-values "bob-one-time-key")
               (loop for (id . key) in (account-one-time-keys bob) collect (list id key))))))

(deftest python-olm
  (with-handles ((bob (python-pickle :account "bob-account"))
                 ((session plaintext)
                  (create-inbound-session bob (python-value "alice-curve25519")
                                          (second (first (python-values "olm-pre-key"))))))
    (ok (equal "a pre-key message ✓" (text plaintext)))
    (ok (equal (python-value "olm-session-id") (session-id session))))
  (testing "a session goes on from Python's pickle"
    (with-handles ((outbound (python-pickle :olm-session "olm-outbound-session"))
                   (inbound (python-pickle :olm-session "olm-inbound-session")))
      (multiple-value-bind (type body) (olm-encrypt outbound "from the same state")
        (ok (equal (first (python-values "olm-same-state")) (list (princ-to-string type) body))))
      (destructuring-bind (type body) (first (python-values "olm-normal"))
        (ok (equal "a normal message"
                   (text (olm-decrypt inbound (parse-integer type) body))))))))

(deftest python-megolm
  (with-handles ((from-key (make-inbound-group-session (python-value "megolm-session-key")))
                 (from-pickle (python-pickle :inbound-group-session "megolm-inbound-session"))
                 (exported (import-inbound-group-session (python-value "megolm-export-2")))
                 (sender (python-pickle :group-session "megolm-group-session")))
    (dolist (session (list from-key from-pickle))
      (ok (equal (python-value "megolm-session-id") (session-id session)))
      (ok (equal '(("first" 0) ("second ✓" 1) ("" 2))
                 (loop for (message) in (python-values "megolm-message")
                       collect (multiple-value-bind (plaintext index)
                                   (group-decrypt session message)
                                 (list (text plaintext) index)))))
      (ok (equal (python-value "megolm-export-2")
                 (export-inbound-group-session session :index 2 :base64 t))))
    (ok (= 2 (first-known-index exported)))
    (ok (equal (python-value "megolm-same-state") (group-encrypt sender "from the same state")))))
