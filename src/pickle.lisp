(in-package #:cl-stack-vodozemac)

;;; Pickles: an object as encrypted text, to store.

(defun handle-pickle (operation handle class function key)
  (with-inputs (((data data-length) key))
    (handle-text operation handle class
                 (lambda (pointer out capacity length)
                   (funcall function pointer data data-length out capacity length)))))

(defgeneric pickle (handle key)
  (:documentation "HANDLE, an account or session, as text encrypted with KEY, 32 octets:
random ones, or derived from a passphrase with a proper function for that. UNPICKLE reads it.
Pickle a session again after each use: an old pickle of it would use keys twice.")
  (:method :before ((handle handle) key)
    (check-secret 'pickle "the pickle key" key 32))
  (:method (handle key)
    (refuse 'pickle "only an account or a session has a pickle, not a ~(~S~)" (kind-of handle)))
  (:method ((account account) key)
    (handle-pickle 'pickle account 'account #'%account-pickle key))
  (:method ((session olm-session) key)
    (handle-pickle 'pickle session 'olm-session #'%session-pickle key))
  (:method ((session group-session) key)
    (handle-pickle 'pickle session 'group-session #'%group-session-pickle key))
  (:method ((session inbound-group-session) key)
    (handle-pickle 'pickle session 'inbound-group-session #'%inbound-group-session-pickle key)))

(defparameter *unpicklers*
  '((:account account %account-unpickle %account-unpickle-libolm)
    (:olm-session olm-session %session-unpickle %session-unpickle-libolm)
    (:group-session group-session %group-session-unpickle %group-session-unpickle-libolm)
    (:inbound-group-session inbound-group-session
     %inbound-group-session-unpickle %inbound-group-session-unpickle-libolm))
  "(kind class function function-for-libolm) of what can be unpickled.")

(defun unpickle (kind text key &key libolm)
  "The object in TEXT, a string that PICKLE made with the same KEY. KIND is :ACCOUNT,
:OLM-SESSION, :GROUP-SESSION or :INBOUND-GROUP-SESSION. With LIBOLM, TEXT is a pickle of the
C library libolm, whose KEY is octets of any length but 0. Such a pickle does not say what it
is: one that has not the size of a KIND is refused, with the code :PICKLE-VERSION or
:PICKLE-FORMAT. Do not try one KIND after another all the same: what is read as the wrong
object would give its secrets away as something to share."
  (check-text 'unpickle "the pickle" text)
  (check-secret 'unpickle "the pickle key" key (if libolm nil 32))
  (destructuring-bind (class function libolm-function)
      (or (rest (assoc kind *unpicklers*))
          (refuse 'unpickle "the kind must be one of ~{~S~^, ~}" (mapcar #'first *unpicklers*)))
    (with-inputs (((data data-length) text)
                  ((key-data key-length) key))
      (call-for-handle 'unpickle class
                       (lambda (new)
                         (funcall (if libolm libolm-function function)
                                  data data-length key-data key-length new))))))

(defun pickle-libolm (account key)
  "ACCOUNT as a pickle of the C library libolm, encrypted with KEY, octets of any length but 0."
  (check-secret 'pickle-libolm "the pickle key" key)
  (handle-pickle 'pickle-libolm account 'account #'%account-pickle-libolm key))
