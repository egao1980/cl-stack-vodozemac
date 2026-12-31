(in-package #:cl-stack-vodozemac)

;;; Short authentication strings: two people compare emoji or numbers to verify each
;;; other's devices (m.sas.v1).

(defun make-sas ()
  "A new SAS with a fresh key, for one verification."
  (call-for-handle 'make-sas 'sas #'%sas-new))

(defun sas-public-key (sas)
  "The public key of SAS, to send to the other device."
  (handle-text 'sas-public-key sas 'sas #'%sas-public-key))

(defun establish-sas (sas their-public-key)
  "The ESTABLISHED-SAS of SAS and the public key of the other device. SAS is closed: its key
is for one exchange. A malformed key leaves it open, one that contributes nothing does not."
  (check-text 'establish-sas "the public key" their-public-key)
  (let ((established
          (handler-bind ((vodozemac-key-error
                           (lambda (condition)
                             (when (eq (vodozemac-error-code condition) :non-contributory-key)
                               (close-handle sas)))))
            (with-inputs (((data data-length) their-public-key))
              (call-for-handle 'establish-sas 'established-sas
                               (lambda (new)
                                 (with-pointer (pointer sas sas 'establish-sas)
                                   (%sas-establish pointer data data-length new))))))))
    (close-handle sas)
    established))

(defun sas-our-public-key (sas)
  "The public key of this side of the ESTABLISHED-SAS SAS."
  (handle-text 'sas-our-public-key sas 'established-sas #'%established-sas-our-key))

(defun sas-their-public-key (sas)
  "The public key of the other side of the ESTABLISHED-SAS SAS."
  (handle-text 'sas-their-public-key sas 'established-sas #'%established-sas-their-key))

(defun sas-bytes (sas info count)
  "COUNT octets, 8160 at most, that both sides derive for the string INFO."
  (check-text 'sas-bytes "the info" info)
  (check-number 'sas-bytes "the count" count 8160)
  (with-inputs (((data data-length) info))
    (handle-octets 'sas-bytes sas 'established-sas
                   (lambda (pointer out capacity length)
                     (%established-sas-bytes pointer data data-length count
                                             out capacity length)))))

(defun call-for-short-sas (operation sas info function)
  "Call FUNCTION with pointers to the seven emoji numbers and the three decimals for INFO."
  (check-text operation "the info" info)
  (cffi:with-foreign-objects ((emoji :uint8 7) (decimals :uint16 3))
    (with-inputs (((data data-length) info))
      (check-status operation
                    (with-pointer (pointer sas established-sas operation)
                      (%established-sas-short pointer data data-length emoji decimals))))
    (funcall function emoji decimals)))

(defun sas-emoji-indices (sas info)
  "The seven emoji to compare for the string INFO, a list of numbers from 0 to 63 into the
table of the Matrix specification."
  (call-for-short-sas 'sas-emoji-indices sas info
                      (lambda (emoji decimals)
                        (declare (ignore decimals))
                        (loop for i below 7 collect (cffi:mem-aref emoji :uint8 i)))))

(defun sas-decimals (sas info)
  "The three numbers to compare for the string INFO, a list of numbers from 1000 to 9191."
  (call-for-short-sas 'sas-decimals sas info
                      (lambda (emoji decimals)
                        (declare (ignore emoji))
                        (loop for i below 3 collect (cffi:mem-aref decimals :uint16 i)))))

(defun sas-mac (sas message info &key invalid-base64)
  "The MAC, a string, of the string MESSAGE for the string INFO: hkdf-hmac-sha256.v2. With
INVALID-BASE64, the hkdf-hmac-sha256 of old clients, which libolm encoded wrongly."
  (check-text 'sas-mac "the message" message)
  (check-text 'sas-mac "the info" info)
  (with-inputs (((data data-length) message)
                ((info-data info-length) info))
    (handle-text 'sas-mac sas 'established-sas
                 (lambda (pointer out capacity length)
                   (%established-sas-mac pointer data data-length info-data info-length
                                         (if invalid-base64 1 0) out capacity length)))))

(defun verify-sas-mac (sas message info mac)
  "T when MAC is the SAS-MAC of MESSAGE for INFO. Otherwise a VODOZEMAC-VERIFICATION-ERROR;
never NIL, so that a check cannot be forgotten."
  (check-text 'verify-sas-mac "the message" message)
  (check-text 'verify-sas-mac "the info" info)
  (check-text 'verify-sas-mac "the MAC" mac)
  (with-inputs (((data data-length) message)
                ((info-data info-length) info)
                ((mac-data mac-length) mac))
    (check-status 'verify-sas-mac
                  (with-pointer (pointer sas established-sas 'verify-sas-mac)
                    (%established-sas-verify-mac pointer data data-length info-data info-length
                                                 mac-data mac-length)))
    t))
