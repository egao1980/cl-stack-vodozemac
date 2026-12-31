(in-package #:cl-stack-vodozemac)

;;; The library answers with a status and no text. A condition carries the
;;; operation, the keyword of the status and fixed words: never an argument, which
;;; could be a secret.

(define-condition vodozemac-error (error)
  ((operation :initarg :operation :reader vodozemac-error-operation
              :documentation "The symbol of the function of this package that failed.")
   (code :initarg :code :reader vodozemac-error-code
         :documentation "A keyword that says why, such as :MAC or :MISSING-MESSAGE-KEY."))
  (:documentation "The root of the conditions of this package.")
  (:report (lambda (condition stream)
             (format stream "~(~A~): ~A."
                     (vodozemac-error-operation condition)
                     (code-text (vodozemac-error-code condition))))))

(define-condition vodozemac-closed-error (vodozemac-error)
  ()
  (:default-initargs :code :closed)
  (:documentation "The handle has been closed."))

(define-condition vodozemac-argument-error (vodozemac-error)
  ((detail :initarg :detail :initform nil :reader vodozemac-argument-error-detail
           :documentation "What was expected and what kind of thing came, or NIL."))
  (:default-initargs :code :argument)
  (:documentation "An argument that is refused before anything was done with it. The
detail describes it by type and length, not by value.")
  (:report (lambda (condition stream)
             (format stream "~(~A~): ~A."
                     (vodozemac-error-operation condition)
                     (or (vodozemac-argument-error-detail condition)
                         (code-text (vodozemac-error-code condition)))))))

(define-condition vodozemac-key-error (vodozemac-error)
  ()
  (:documentation "A key that is malformed (:KEY-FORMAT, :SESSION-KEY-FORMAT) or unsafe to
use (:NON-CONTRIBUTORY-KEY)."))

(define-condition vodozemac-message-error (vodozemac-error)
  ()
  (:documentation "A message, signature or MAC that cannot be parsed (:MESSAGE-FORMAT) or is
of another version of the protocol (:MESSAGE-VERSION)."))

(define-condition vodozemac-verification-error (vodozemac-error)
  ()
  (:documentation "A signature (:SIGNATURE) or the MAC of a verification (:MAC) that does not
verify: do not trust what it came with."))

(define-condition vodozemac-decryption-error (vodozemac-error)
  ()
  (:documentation "A well-formed message that this session cannot decrypt: :MAC,
:SIGNATURE, :PADDING, :MISSING-MESSAGE-KEY (decrypted before, or its key was
dropped), :MESSAGE-GAP, :UNKNOWN-MESSAGE-INDEX. OLM-DECRYPT and GROUP-DECRYPT signal
it with the restart USE-VALUE."))

(define-condition vodozemac-session-error (vodozemac-error)
  ()
  (:documentation "A session that cannot be made: :MISSING-ONE-TIME-KEY,
:MISMATCHED-IDENTITY-KEY, :UNCONNECTED."))

(define-condition vodozemac-pickle-error (vodozemac-error)
  ()
  (:documentation "A pickle that cannot be read: :PICKLE-KEY (another key, or a changed
pickle), :PICKLE-FORMAT, :PICKLE-VERSION."))

(define-condition vodozemac-internal-error (vodozemac-error)
  ()
  (:documentation "A panic in the library. Close the handle: it answers nothing else from
now on."))

(defparameter *statuses*
  #((1 :argument vodozemac-argument-error "an argument is out of range")
    (2 :buffer-too-small vodozemac-internal-error "the library asked for more memory than it said")
    (3 :internal vodozemac-internal-error "the library failed inside; close this handle")
    (4 :key-format vodozemac-key-error "the key is not a valid key")
    (5 :non-contributory-key vodozemac-key-error
     "the key would give a shared secret that anybody can know")
    (6 :message-format vodozemac-message-error "the text is malformed")
    (7 :message-version vodozemac-message-error "the message is of an unsupported version")
    (8 :signature vodozemac-verification-error "the signature does not verify")
    (9 :mac vodozemac-verification-error "the MAC does not match")
    (10 :padding vodozemac-decryption-error "the padding is invalid")
    (11 :missing-message-key vodozemac-decryption-error
     "the message was decrypted before, or its key was dropped")
    (12 :message-gap vodozemac-decryption-error "the message is too far ahead of the last one")
    (13 :unknown-message-index vodozemac-decryption-error
     "the message index is before the first one this session knows")
    (14 :missing-one-time-key vodozemac-session-error
     "the one-time key of the message is not in the account")
    (15 :mismatched-identity-key vodozemac-session-error
     "the message is from another identity key")
    (16 :session-key-format vodozemac-key-error "the session key is malformed")
    (17 :pickle-key vodozemac-pickle-error "the pickle key is wrong, or the pickle was changed")
    (18 :pickle-format vodozemac-pickle-error "the pickle does not hold such an object")
    (19 :pickle-version vodozemac-pickle-error "the pickle is of an unsupported version")
    (20 :unconnected vodozemac-session-error "the sessions are not of the same group session")
    (21 :sas-used vodozemac-closed-error "the key exchange was done already"))
  "(status code condition text) of each status of shim/src/lib.rs but 0, in order.")

(defun code-text (code)
  "The fixed words for CODE."
  (or (fourth (find code *statuses* :key #'second))
      (if (eq code :closed) "the handle is closed" "unknown status")))

(defun status-condition (operation status &key decrypting)
  "The condition of STATUS for OPERATION. While DECRYPTING, a signature or MAC that does
not match is a VODOZEMAC-DECRYPTION-ERROR like the other reasons."
  (destructuring-bind (code class)
      (if (<= 1 status (length *statuses*))
          (subseq (svref *statuses* (1- status)) 1 3)
          '(:unknown vodozemac-internal-error))
    (make-condition (if (and decrypting (eq class 'vodozemac-verification-error))
                        'vodozemac-decryption-error
                        class)
                    :operation operation :code code)))

(defun refuse (operation control &rest arguments)
  "Signal the VODOZEMAC-ARGUMENT-ERROR of OPERATION. ARGUMENTS must hold no secret."
  (error 'vodozemac-argument-error :operation operation
                                   :detail (apply #'format nil control arguments)))
