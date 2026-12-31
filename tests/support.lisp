(in-package #:cl-stack-vodozemac/tests)

(defun text (octets)
  "The string of the UTF-8 in OCTETS."
  (decode-utf-8-strict octets))

(defun filled (count value)
  "COUNT octets of VALUE."
  (make-array count :element-type '(unsigned-byte 8) :initial-element value))

(defun fixture-rows (file)
  "The lists of tab-separated values in the lines of FILE in tests/, comments left out."
  (with-open-file (stream (asdf:system-relative-pathname "cl-stack-vodozemac"
                                                         (concatenate 'string "tests/" file)))
    (loop for line = (read-line stream nil)
          while line
          unless (uiop:string-prefix-p "#" line)
            collect (uiop:split-string (string-right-trim '(#\Return) line)
                                       :separator '(#\Tab)))))

(defun code-of (function)
  "The code of the VODOZEMAC-ERROR that FUNCTION signals and the type of it, or :NONE."
  (handler-case (progn (funcall function) :none)
    (vodozemac-error (condition)
      (values (vodozemac-error-code condition) (type-of condition)))))

(defmacro fails (form type code)
  "A check that FORM signals a condition of exactly TYPE with CODE."
  `(ok (equal (list ,code ,type) (multiple-value-list (code-of (lambda () ,form))))))

(defun changed (text index)
  "TEXT, base64, with another character at INDEX."
  (let ((copy (copy-seq text)))
    (setf (char copy index) (if (char= #\A (char copy index)) #\B #\A))
    copy))

(defun change-octet (text index function)
  "TEXT, base64, with FUNCTION called on the octet at INDEX of what it encodes."
  (let ((octets (copy-seq (encoding-protocol:decode text :encoding :base64))))
    (setf (aref octets index) (funcall function (aref octets index)))
    (string-right-trim "=" (encoding-protocol:encode octets :encoding :base64))))

(defun use-value-offered-p (function)
  "Whether the VODOZEMAC-ERROR that FUNCTION signals comes with the restart USE-VALUE, and
its code."
  (block nil
    (handler-bind ((vodozemac-error
                     (lambda (condition)
                       (return (values (and (find-restart 'use-value condition) t)
                                       (vodozemac-error-code condition))))))
      (funcall function)
      :no-error)))

(defun one-time-key (account)
  "A fresh one-time key of ACCOUNT, marked as published."
  (generate-one-time-keys account 1)
  (prog1 (cdr (first (account-one-time-keys account)))
    (mark-keys-as-published account)))

(defun call-with-sessions (function)
  "Call FUNCTION with two accounts and the two ends of a session between them."
  (with-handles ((alice (make-account))
                 (bob (make-account))
                 (outbound (create-outbound-session alice (account-curve25519-key bob)
                                                    (one-time-key bob)))
                 (inbound (create-inbound-session bob (account-curve25519-key alice)
                                                  (nth-value 1 (olm-encrypt outbound "hello")))))
    (funcall function alice bob outbound inbound)))

(defmacro with-sessions ((alice bob outbound inbound) &body body)
  `(call-with-sessions (lambda (,alice ,bob ,outbound ,inbound)
                         (declare (ignorable ,alice ,bob ,outbound ,inbound))
                         ,@body)))

(defun send (from to plaintext)
  "The string that the session TO decrypts from what FROM encrypts."
  (multiple-value-bind (type message) (olm-encrypt from plaintext)
    (text (olm-decrypt to type message))))

(defun call-with-group (function)
  (with-handles ((sender (make-group-session))
                 (receiver (make-inbound-group-session (group-session-key sender))))
    (funcall function sender receiver)))

(defmacro with-group ((sender receiver) &body body)
  "Run BODY with the two ends of a new group session."
  `(call-with-group (lambda (,sender ,receiver) ,@body)))
