(in-package #:cl-stack-vodozemac/tests)

(deftest megolm-round-trip
  (with-group (sender receiver)
    (ok (equal (session-id sender) (session-id receiver)))
    (ok (= 0 (group-session-message-index sender) (first-known-index receiver)))
    (let ((messages (loop for word in '("zero" "eins ✓" "")
                          collect (group-encrypt sender word))))
      (ok (= 3 (group-session-message-index sender)))
      (testing "in any order, and again"
        (loop for index in '(2 0 1 1)
              do (multiple-value-bind (plaintext number) (group-decrypt receiver (nth index messages))
                   (ok (equal (nth index '("zero" "eins ✓" "")) (text plaintext)))
                   (ok (= index number))))))))

(deftest a-late-receiver
  (with-handles ((sender (make-group-session)))
    (let ((early (group-encrypt sender "early")))
      (with-handles ((receiver (make-inbound-group-session (group-session-key sender :base64 t))))
        (ok (= 1 (first-known-index receiver)))
        (ok (equal "late" (text (group-decrypt receiver (group-encrypt sender "late")))))
        (fails (group-decrypt receiver early)
               'vodozemac-decryption-error :unknown-message-index)
        (ok (eq :placeholder
                (handler-bind ((vodozemac-decryption-error
                                 (lambda (condition) (use-value :placeholder condition))))
                  (group-decrypt receiver early))))))))

;; tests/test_group_session.cpp of libolm (Apache-2.0), "Inbound group session
;; export/import" and "Invalid signature group message": the session key, the message
;; that says "Message".
(defparameter *libolm-group-vectors*
  '(("AgAAAAAwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMzQ1Njc4OUFCREVGMDEyMzQ1Njc4OUFCQ0RFRjAxMjM0NTY3ODlBQkRFRjAxMjM0NTY3ODlBQkNERUYwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMw0bdg1BDq4Px/slBow06q8n/B9WBfwWYyNOB8DlUmXGGwrFmaSb9bR/eY8xgERrxmP07hFmD9uqA2p8PMHdnV5ysmgufE6oLZ5+8/mWQOW3VVTnDIlnwd8oHUYRuk8TCQ"
     "AwgAEhAcbh6UpbByoyZxufQ+h2B+8XHMjhR69G8F4+qjMaFlnIXusJZX3r8LnRORG9T3DXFdbVuvIWrLyRfm4i8QRbe8VPwGRFG57B1CtmxanuP8bHtnnYqlwPsD")
    ("AgAAAAAwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMzQ1Njc4OUFCREVGMDEyMzQ1Njc4OUFCQ0RFRjAxMjM0NTY3ODlBQkRFRjAxMjM0NTY3ODlBQkNERUYwMTIzNDU2Nzg5QUJERUYwMTIzNDU2Nzg5QUJDREVGMDEyMztqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop4lx1cSN3Xv1TgfLPW8rhGiW+hHiMxd36nRuxscNv9k4oJA/KP+o0mi1wv44StrEJ1wwx9WZHBUIWkQbaBSuBDw"
     "AwgAEhAcbh6UpbByoyZxufQ+h2B+8XHMjhR69G8nP4pNZGl/3QMgrzCZPmP+F2aPLyKPzxRPBMUkeXRJ6Iqm5NeOdx2eERgTW7P20CM+lL3Xpk+ZUOOPvsSQNaAL")))

(deftest-parametrize libolm-group-message
    ((session-key message) :rows *libolm-group-vectors*)
  (with-handles ((session (make-inbound-group-session session-key)))
    (multiple-value-bind (plaintext index) (group-decrypt session message)
      (ok (equal "Message" (text plaintext)))
      (ok (= 0 index)))
    (testing "exported and imported"
      (with-handles ((imported (import-inbound-group-session (export-inbound-group-session session))))
        (ok (equal "Message" (text (group-decrypt imported message))))))
    (testing "with the last character of the signature twiddled, as libolm does"
      (let ((twiddled (copy-seq message)))
        (setf (char twiddled (1- (length twiddled))) #\E)
        (fails (group-decrypt session twiddled) 'vodozemac-decryption-error :signature)))))

(deftest export-and-import
  (with-group (sender receiver)
    (let ((first-message (group-encrypt sender "0"))
          (second-message (group-encrypt sender "1")))
      (dolist (base64 '(nil t))
        (with-handles ((imported (import-inbound-group-session
                                  (export-inbound-group-session receiver :index 1 :base64 base64))))
          (ok (equal (session-id sender) (session-id imported)))
          (ok (= 1 (first-known-index imported)))
          (fails (group-decrypt imported first-message)
                 'vodozemac-decryption-error :unknown-message-index)
          (ok (equal "1" (text (group-decrypt imported second-message))))
          (fails (export-inbound-group-session imported :index 0)
                 'vodozemac-decryption-error :unknown-message-index)))
      (testing "a session key is not an exported key, nor the other way round"
        (fails (make-inbound-group-session (export-inbound-group-session receiver))
               'vodozemac-key-error :session-key-format)
        (fails (import-inbound-group-session (group-session-key sender))
               'vodozemac-key-error :session-key-format)
        (fails (make-inbound-group-session "") 'vodozemac-key-error :session-key-format))
      (testing "a changed session key"
        (let ((key (group-session-key sender)))
          (setf (aref key 20) (logxor 1 (aref key 20)))
          (fails (make-inbound-group-session key) 'vodozemac-verification-error :signature))))))

(deftest compare-advance-merge
  (with-group (sender whole)
    (with-handles ((part (make-inbound-group-session (group-session-key sender)))
                   (other-sender (make-group-session))
                   (other (make-inbound-group-session (group-session-key other-sender))))
      (ok (eq :equal (compare-inbound-group-sessions whole part)))
      (ok (eq :equal (compare-inbound-group-sessions whole whole)))
      (ok (advance-inbound-group-session part 10))
      (ng (advance-inbound-group-session part 10))
      (ok (= 10 (first-known-index part)))
      (ok (eq :better (compare-inbound-group-sessions whole part)))
      (ok (eq :worse (compare-inbound-group-sessions part whole)))
      (ok (eq :unconnected (compare-inbound-group-sessions whole other)))
      (with-handles ((merged (merge-inbound-group-sessions part whole)))
        (ok (= 0 (first-known-index merged)))
        (ok (equal "x" (text (group-decrypt merged (group-encrypt sender "x"))))))
      (fails (merge-inbound-group-sessions whole other) 'vodozemac-session-error :unconnected))))

(deftest megolm-refusals
  (with-group (sender receiver)
    (with-group (other-sender other-receiver)
      (declare (ignore other-receiver))
      (fails (group-decrypt receiver (group-encrypt other-sender "x"))
             'vodozemac-decryption-error :signature))
    (fails (group-decrypt receiver "nonsense") 'vodozemac-message-error :message-version)
    (fails (group-decrypt receiver "") 'vodozemac-message-error :message-format)
    (fails (group-encrypt receiver "x") 'vodozemac-argument-error :argument)
    (fails (group-encrypt sender :x) 'vodozemac-argument-error :argument)))

;; See one-message-in-several-encodings.
(deftest one-group-message-in-several-encodings
  (with-group (sender receiver)
    (let* ((message (group-encrypt sender "x"))
           ;; The version, then the tag of the index: field 1, now 5.
           (other (change-octet message 1 (constantly #x28))))
      (ng (equal message other))
      (multiple-value-bind (plaintext index) (group-decrypt receiver other)
        (ok (equal "x" (text plaintext)))
        (ok (= 0 index))))))
