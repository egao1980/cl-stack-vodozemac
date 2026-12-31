(defpackage #:cl-stack-vodozemac/parity
  (:use #:cl #:cl-stack-vodozemac)
  (:export #:run-parity))

(in-package #:cl-stack-vodozemac/parity)

;;; Lisp and the Python package vodozemac talk to each other, both ways. peer.py answers
;;; one line per command.

(defvar *peer* nil
  "The process of peer.py.")

(defvar *results* nil
  "(name . agreed) of each check, last first.")

(defparameter *pickle-key*
  (coerce (loop for i below 32 collect i) '(vector (unsigned-byte 8)))
  "PICKLE_KEY of peer.py. For tests only.")

(defparameter *command*
  '("uv" "run" "--no-project" "--with" "vodozemac==0.10.0" "python"))

(defun peer (command &rest arguments)
  "The values that Python answers to COMMAND, a list of strings, or (:REFUSED type text)."
  (let ((out (process-protocol:stdin *peer*)))
    (format out "~A~{~C~A~}~%" command
            (loop for argument in arguments collect #\Tab collect argument))
    (finish-output out))
  (let* ((line (or (read-line (process-protocol:stdout *peer*) nil)
                   (error "peer.py ended at ~A" command)))
         (fields (uiop:split-string (string-right-trim '(#\Return) line) :separator '(#\Tab))))
    (if (equal "ok" (first fields)) (rest fields) (cons :refused (rest fields)))))

(defun to-wire (text)
  "The unpadded base64 of the UTF-8 of TEXT."
  (string-right-trim "=" (encoding-protocol:encode (encoding-protocol:encode-utf-8 text)
                                                   :encoding :base64)))

(defun refusal (function)
  "The code of the VODOZEMAC-ERROR that FUNCTION signals, or NIL."
  (handler-case (progn (funcall function) nil)
    (vodozemac-error (condition) (vodozemac-error-code condition))))

(defparameter *python-refusals*
  '((:mac "OlmDecryptionException" "invalid MAC")
    (:missing-message-key "OlmDecryptionException" "message key with the given key")
    (:signature "MegolmDecryptionException" "signature on the message was invalid")
    (:signature "SignatureException" "signature was invalid")
    (:mac "SasException" "MAC"))
  "(code type words): how Python says what this binding says with a code.")

(defun python-refusal (answer)
  "The code for ANSWER of PEER, or ANSWER when it is no refusal or for another reason, such
as an error in peer.py."
  (or (and (eq :refused (first answer))
           (loop for (code type words) in *python-refusals*
                 when (and (equal type (second answer)) (search words (third answer)))
                   return code))
      answer))

(defun changed (text)
  "TEXT, base64, with another character near its end."
  (let ((copy (copy-seq text))
        (index (- (length text) 6)))
    (setf (char copy index) (if (char= #\A (char copy index)) #\B #\A))
    copy))

(defun agree (name ours theirs)
  "Record whether OURS and THEIRS, from the two sides, are EQUALP."
  (let ((agreed (equalp ours theirs)))
    (push (cons name agreed) *results*)
    (format t "~:[DIFFER~;agree ~]  ~A~%" agreed name)))

(defun check-signatures ()
  (with-handles ((account (make-account)))
    (let ((python-key (second (peer "account" "signer"))))
      (agree "Lisp verifies a signature by Python" t
             (ed25519-verify python-key "text ✓"
                             (first (peer "sign" "signer" (to-wire "text ✓"))))))
    (let ((signature (account-sign account "text ✓")))
      (agree "Python verifies a signature by Lisp" '("true")
             (peer "verify" (account-ed25519-key account) (to-wire "text ✓") signature))
      (agree "both refuse it for another text" '(:signature :signature)
             (list (refusal (lambda ()
                              (ed25519-verify (account-ed25519-key account) "other" signature)))
                   (python-refusal (peer "verify" (account-ed25519-key account)
                                         (to-wire "other") signature)))))))

(defun lisp-to-python (who session peer-session text)
  "Lisp encrypts, Python decrypts; a changed copy first, a second copy after."
  (multiple-value-bind (type body) (olm-encrypt session text)
    (let ((type (princ-to-string type)))
      (agree (format nil "~A: Python refuses a changed message" who) :mac
             (python-refusal (peer "decrypt" peer-session type (changed body))))
      (agree (format nil "~A: Python decrypts type ~A" who type) (list (to-wire text))
             (peer "decrypt" peer-session type body))
      (agree (format nil "~A: Python refuses it a second time" who) :missing-message-key
             (python-refusal (peer "decrypt" peer-session type body))))))

(defun python-to-lisp (who session peer-session text)
  "Python encrypts, Lisp decrypts; a changed copy first, a second copy after."
  (destructuring-bind (type body) (peer "encrypt" peer-session (to-wire text))
    (let ((number (parse-integer type)))
      (agree (format nil "~A: Lisp refuses a changed message" who) :mac
             (refusal (lambda () (olm-decrypt session number (changed body)))))
      (agree (format nil "~A: Lisp decrypts type ~A" who type)
             (encoding-protocol:encode-utf-8 text) (olm-decrypt session number body))
      (agree (format nil "~A: Lisp refuses it a second time" who) :missing-message-key
             (refusal (lambda () (olm-decrypt session number body)))))))

(defun check-olm-from-lisp (account their-key their-one-time-key)
  (with-handles ((session (create-outbound-session account their-key their-one-time-key)))
    (let ((body (nth-value 1 (olm-encrypt session "from Lisp ✓"))))
      (agree "Olm from Lisp: Python opens the session"
             (list (to-wire "from Lisp ✓") (session-id session))
             (peer "inbound" "bob" "bob-session" (account-curve25519-key account) body)))
    (python-to-lisp "Olm from Lisp" session "bob-session" "an answer")
    (lisp-to-python "Olm from Lisp" session "bob-session" "and back ✓")))

(defun check-olm-from-python (account their-key)
  (generate-one-time-keys account 1)
  (let* ((one-time-key (cdr (first (account-one-time-keys account))))
         (id (first (peer "outbound" "bob" "to-lisp" (account-curve25519-key account) one-time-key)))
         (body (second (peer "encrypt" "to-lisp" (to-wire "from Python ✓")))))
    (with-handles (((session plaintext) (create-inbound-session account their-key body)))
      (agree "Olm from Python: Lisp opens the session"
             (list (encoding-protocol:encode-utf-8 "from Python ✓") id)
             (list plaintext (session-id session)))
      (lisp-to-python "Olm from Python" session "to-lisp" "an answer")
      (python-to-lisp "Olm from Python" session "to-lisp" "and back ✓"))))

(defun check-olm ()
  (with-handles ((account (make-account)))
    (let* ((keys (peer "account" "bob"))
           (their-key (first keys))
           (their-one-time-key (third keys)))
      (check-olm-from-lisp account their-key their-one-time-key)
      (check-olm-from-python account their-key))))

(defun check-megolm-from-lisp ()
  (with-handles ((group (make-group-session))
                 (own (make-inbound-group-session (group-session-key group))))
    (agree "Megolm from Lisp: the session id" (list (session-id group))
           (peer "receive" "from-lisp" (group-session-key group :base64 t)))
    (loop for text in '("first" "second ✓" "")
          for index from 0
          for message = (group-encrypt group text)
          do (agree (format nil "Megolm from Lisp: Python decrypts message ~D" index)
                    (list (to-wire text) (princ-to-string index))
                    (peer "group_decrypt" "from-lisp" message))
             (agree (format nil "Megolm from Lisp: Python refuses message ~D changed" index)
                    :signature
                    (python-refusal (peer "group_decrypt" "from-lisp" (changed message)))))
    (agree "Megolm from Lisp: the same export at 2"
           (list (export-inbound-group-session own :index 2 :base64 t))
           (peer "export" "from-lisp" "2"))
    (agree "Megolm from Lisp: Python imports Lisp's export" (list (session-id group) "1")
           (peer "receive_exported" "imported"
                 (export-inbound-group-session own :index 1 :base64 t)))))

(defun check-megolm-from-python ()
  (destructuring-bind (id key) (peer "group" "python-group")
    (with-handles ((receiver (make-inbound-group-session key)))
      (agree "Megolm from Python: the session id" (session-id receiver) id)
      (loop for text in '("first" "second ✓" "")
            for index from 0
            for message = (first (peer "group_encrypt" "python-group" (to-wire text)))
            do (agree (format nil "Megolm from Python: Lisp decrypts message ~D" index)
                      (list (encoding-protocol:encode-utf-8 text) index)
                      (multiple-value-list (group-decrypt receiver message)))
               (agree (format nil "Megolm from Python: Lisp refuses message ~D changed" index)
                      :signature
                      (refusal (lambda () (group-decrypt receiver (changed message))))))
      (peer "receive" "python-own" key)
      (with-handles ((imported (import-inbound-group-session
                                (first (peer "export" "python-own" "2")))))
        (agree "Megolm from Python: Lisp imports Python's export" (list id 2)
               (list (session-id imported) (first-known-index imported)))))))

(defun check-account-pickle (account)
  (agree "pickle: Python reads Lisp's account" '("true")
         (peer "unpickle" "account" "account" (pickle account *pickle-key*)))
  (agree "pickle: with the same keys"
         (list (account-curve25519-key account) (account-ed25519-key account))
         (peer "keys" "account"))
  (with-handles ((again (unpickle :account (first (peer "pickle" "account")) *pickle-key*)))
    (agree "pickle: and Lisp reads it back from Python" (account-ed25519-key account)
           (account-ed25519-key again))))

(defun check-session-pickles (account other)
  "From one pickled state both sides encrypt the same bytes."
  (generate-one-time-keys other 1)
  (with-handles ((session (create-outbound-session account (account-curve25519-key other)
                                                   (cdr (first (account-one-time-keys other)))))
                 (group (make-group-session))
                 (receiver (make-inbound-group-session (group-session-key group))))
    (peer "unpickle" "olm-session" "session" (pickle session *pickle-key*))
    (agree "pickle: the same Olm message from the same state"
           (multiple-value-bind (type body) (olm-encrypt session "x")
             (list (princ-to-string type) body))
           (peer "encrypt" "session" (to-wire "x")))
    (peer "unpickle" "group-session" "group" (pickle group *pickle-key*))
    (let ((message (group-encrypt group "x")))
      (agree "pickle: the same Megolm message from the same state" (list message)
             (peer "group_encrypt" "group" (to-wire "x")))
      (peer "unpickle" "inbound-group-session" "receiver" (pickle receiver *pickle-key*))
      (agree "pickle: Python decrypts with an inbound group session of Lisp"
             (list (to-wire "x") "0")
             (peer "group_decrypt" "receiver" message)))))

(defun check-pickles ()
  (with-handles ((account (make-account))
                 (other (make-account)))
    (check-account-pickle account)
    (check-session-pickles account other)))

(defun check-sas ()
  (let* ((sas (make-sas))
         (our-key (sas-public-key sas))
         (info "MATRIX_KEY_VERIFICATION_SAS|lisp|python ✓"))
    (with-handles ((sas (establish-sas sas (first (peer "sas" "sas")))))
      (peer "establish" "sas" our-key)
      (agree "SAS: emoji and decimals"
             (list (format nil "~{~D~^ ~}" (sas-emoji-indices sas info))
                   (format nil "~{~D~^ ~}" (sas-decimals sas info)))
             (peer "short" "sas" info))
      (agree "SAS: the MAC, and the MAC in the old wrong base64"
             (list (sas-mac sas "a key" info) (sas-mac sas "a key" info :invalid-base64 t))
             (peer "mac" "sas" "a key" info))
      (agree "SAS: Python verifies Lisp's MAC" '("true")
             (peer "verify_mac" "sas" "a key" info (sas-mac sas "a key" info)))
      (agree "SAS: Lisp verifies Python's MAC" t
             (verify-sas-mac sas "a key" info (first (peer "mac" "sas" "a key" info))))
      (agree "SAS: both refuse the MAC of another key" '(:mac :mac)
             (list (refusal (lambda ()
                              (verify-sas-mac sas "another" info (sas-mac sas "a key" info))))
                   (python-refusal (peer "verify_mac" "sas" "another" info
                                         (sas-mac sas "a key" info))))))))

(defun run-parity ()
  "Run every check against peer.py and print the count. True when all agree."
  (let* ((*results* nil)
         (script (asdf:system-relative-pathname "cl-stack-vodozemac" "tests/parity/peer.py"))
         (*peer* (process-protocol:launch
                  (append *command* (list (uiop:native-namestring script) "serve"))
                  :env '(("PYTHONUTF8" . "1"))
                  :external-format :utf-8)))
    (unwind-protect
         (progn
           (format t "Lisp: vodozemac ~A. Python: vodozemac ~A.~%"
                   (vodozemac-version) (first (peer "version")))
           (check-signatures)
           (check-olm)
           (check-megolm-from-lisp)
           (check-megolm-from-python)
           (check-pickles)
           (check-sas))
      (close (process-protocol:stdin *peer*))
      (process-protocol:wait *peer*))
    (let ((agreed (count t *results* :key #'cdr)))
      (format t "~D of ~D agree~%" agreed (length *results*))
      (= agreed (length *results*)))))
