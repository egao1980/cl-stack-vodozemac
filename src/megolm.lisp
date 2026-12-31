(in-package #:cl-stack-vodozemac)

;;; Megolm: one sender, many receivers. Only version 1, m.megolm.v1.aes-sha2.

(defun make-group-session ()
  "A new GROUP-SESSION, the sender's end. Send GROUP-SESSION-KEY to each receiver over Olm."
  (call-for-handle 'make-group-session 'group-session #'%group-session-new))

(defun group-session-message-index (session)
  "The index of the next message that SESSION encrypts."
  (handle-number 'group-session-message-index session 'group-session
                 #'%group-session-message-index :uint32))

(defun group-session-key (session &key base64)
  "The secret that decrypts what SESSION encrypts from now on: octets, or with BASE64 a
string, as in the \"session_key\" of an m.room_key event. Prefer the octets where there is
a choice: WIPE-OCTETS does not take a string."
  (if base64
      (handle-text 'group-session-key session 'group-session #'%group-session-key-base64)
      (handle-octets 'group-session-key session 'group-session #'%group-session-key)))

(defun group-encrypt (session plaintext)
  "The message, a string, of PLAINTEXT, a string or octets, encrypted with the GROUP-SESSION
SESSION."
  (check-data 'group-encrypt "the plaintext" plaintext)
  (with-inputs (((data data-length) plaintext))
    (multiple-value-bind (status octets)
        (with-pointer (pointer session group-session 'group-encrypt)
          (call-for-octets (lambda (out capacity length)
                             (%group-session-encrypt pointer data data-length
                                                     out capacity length))
                           :size (message-size-bound plaintext)))
      (check-status 'group-encrypt status)
      (octets-text octets))))

;;; --- receivers

(defun inbound-from-key (operation key function)
  "The INBOUND-GROUP-SESSION that the raw FUNCTION makes of KEY, octets or a string."
  (check-data operation "the session key" key)
  (with-inputs (((data data-length) key))
    (call-for-handle operation 'inbound-group-session
                     (lambda (new)
                       (funcall function data data-length (if (stringp key) 1 0) new)))))

(defun make-inbound-group-session (session-key)
  "The receiver's end of a group session, from the SESSION-KEY of the sender: octets, or a
string of base64."
  (inbound-from-key 'make-inbound-group-session session-key #'%inbound-group-session-new))

(defun import-inbound-group-session (exported-key)
  "The receiver's end of a group session, from what EXPORT-INBOUND-GROUP-SESSION returned:
octets, or a string of base64. Nothing proves that the key is the sender's."
  (inbound-from-key 'import-inbound-group-session exported-key
                    #'%inbound-group-session-import))

(defun group-decrypt (session message)
  "The plaintext, octets, of MESSAGE, a string, and its index. The same message is decrypted
every time: to notice a replay, remember which index belongs to which event. Do not compare
MESSAGE for that, one message has several encodings.

A VODOZEMAC-DECRYPTION-ERROR offers the restart USE-VALUE, to return a placeholder, with no
index. Anybody can cause that error with a forged MESSAGE: what the restart returns is not
from the sender, and must not look like it."
  (check-text 'group-decrypt "the message" message)
  (cffi:with-foreign-object (index :uint32)
    (with-inputs (((data data-length) message))
      (multiple-value-bind (status plaintext)
          (with-pointer (pointer session inbound-group-session 'group-decrypt)
            (call-for-octets (lambda (out capacity length)
                               (%inbound-group-session-decrypt pointer data data-length index
                                                               out capacity length))
                             :size data-length))
        (decrypted 'group-decrypt status
                   (lambda () (values plaintext (cffi:mem-ref index :uint32))))))))

(defun first-known-index (session)
  "The index of the first message that the INBOUND-GROUP-SESSION SESSION can decrypt."
  (handle-number 'first-known-index session 'inbound-group-session
                 #'%inbound-group-session-first-known-index :uint32))

(defconstant +last-message-index+ #xFFFFFFFF)

(defun advance-inbound-group-session (session index)
  "Make SESSION forget how to decrypt the messages before INDEX. T, or NIL when it could not
decrypt them anyway."
  (check-number 'advance-inbound-group-session "the index" index +last-message-index+)
  (plusp (handle-number 'advance-inbound-group-session session 'inbound-group-session
                        (lambda (pointer advanced)
                          (%inbound-group-session-advance pointer index advanced))
                        :uint32)))

(defun export-inbound-group-session (session &key index base64)
  "The secret that decrypts the messages of SESSION from INDEX on, the first known one by
default: octets, or with BASE64 a string, as in key exports and backups."
  (let ((index (or index (first-known-index session))))
    (check-number 'export-inbound-group-session "the index" index +last-message-index+)
    (let ((key (handle-octets 'export-inbound-group-session session 'inbound-group-session
                              (lambda (pointer out capacity length)
                                (%inbound-group-session-export pointer index (if base64 1 0)
                                                               out capacity length)))))
      (if base64 (octets-text key) key))))

(defun call-with-copy (operation session function)
  "Call FUNCTION with the pointer of a copy of the INBOUND-GROUP-SESSION SESSION, closed
afterwards. An operation on two sessions works on a copy of the second, so it never holds
two locks."
  (with-handles ((copy (call-for-handle operation 'inbound-group-session
                                        (lambda (new)
                                          (with-pointer (pointer session inbound-group-session
                                                         operation)
                                            (%inbound-group-session-copy pointer new))))))
    (funcall function (handle-pointer copy))))

(defun compare-inbound-group-sessions (session other)
  "How SESSION compares with OTHER: :EQUAL, :BETTER (it decrypts from an earlier message on),
:WORSE, or :UNCONNECTED when they are not of the same group session."
  (call-with-copy 'compare-inbound-group-sessions other
                  (lambda (other)
                    (svref #(:equal :better :worse :unconnected)
                           (handle-number 'compare-inbound-group-sessions session
                                          'inbound-group-session
                                          (lambda (pointer ordering)
                                            (%inbound-group-session-compare pointer other
                                                                            ordering))
                                          :uint32)))))

(defun merge-inbound-group-sessions (session other)
  "A new INBOUND-GROUP-SESSION with the best of SESSION and OTHER: the earlier first index,
and the proof of the sender when one has it. Sessions of different group sessions signal a
VODOZEMAC-SESSION-ERROR."
  (call-with-copy 'merge-inbound-group-sessions other
                  (lambda (other)
                    (call-for-handle 'merge-inbound-group-sessions 'inbound-group-session
                                     (lambda (new)
                                       (with-pointer (pointer session inbound-group-session
                                                      'merge-inbound-group-sessions)
                                         (%inbound-group-session-merge pointer other new)))))))
