(in-package #:cl-stack-vodozemac/tests)

(defun call-with-sas-pair (function)
  (let ((alice (make-sas))
        (bob (make-sas)))
    (let ((alice-key (sas-public-key alice))
          (bob-key (sas-public-key bob)))
      (with-handles ((alice (establish-sas alice bob-key))
                     (bob (establish-sas bob alice-key)))
        (funcall function alice bob alice-key bob-key)))))

(defun emoji-of (bytes)
  "The Matrix specification's seven emoji numbers: the first 42 bits of BYTES, six each."
  (let ((number (reduce (lambda (sum byte) (+ (* 256 sum) byte)) bytes)))
    (loop for position from 42 downto 6 by 6 collect (ldb (byte 6 position) number))))

(defun decimals-of (bytes)
  "The Matrix specification's three decimals: the first 39 bits of BYTES, thirteen each."
  (let ((number (reduce (lambda (sum byte) (+ (* 256 sum) byte)) bytes)))
    (loop for position in '(35 22 9) collect (+ 1000 (ldb (byte 13 position) number)))))

(deftest sas-agreement
  (call-with-sas-pair
   (lambda (alice bob alice-key bob-key)
     (ok (equal alice-key (sas-our-public-key alice)))
     (ok (equal alice-key (sas-their-public-key bob)))
     (ok (equal bob-key (sas-their-public-key alice)))
     (let ((bytes (sas-bytes alice "INFO" 6)))
       (ok (equalp bytes (sas-bytes bob "INFO" 6)))
       (ng (equalp bytes (sas-bytes bob "OTHER" 6)))
       (ok (equal (emoji-of bytes) (sas-emoji-indices alice "INFO")))
       (ok (equal (emoji-of bytes) (sas-emoji-indices bob "INFO")))
       (ok (equal (decimals-of bytes) (sas-decimals alice "INFO")))
       (ok (equal (decimals-of bytes) (sas-decimals bob "INFO"))))
     (ok (= 8160 (length (sas-bytes alice "INFO" 8160))))
     (fails (sas-bytes alice "INFO" 8161) 'vodozemac-argument-error :argument))))

;; The device names of vodozemac's own test, src/sas.rs.
(defparameter *mac-info*
  "MATRIX_KEY_VERIFICATION_MAC@bob:example.comBBBBBBBBBB@alice:example.comAAAAAAAAAA$1234567890KEY_IDS")

(deftest sas-macs
  (call-with-sas-pair
   (lambda (alice bob alice-key bob-key)
     (declare (ignore alice-key bob-key))
     (let ((mac (sas-mac bob "ed25519:BBBBBBBBBB" *mac-info*)))
       (ok (eq t (verify-sas-mac alice "ed25519:BBBBBBBBBB" *mac-info* mac)))
       (ok (equal mac (sas-mac alice "ed25519:BBBBBBBBBB" *mac-info*)))
       (ng (equal mac (sas-mac alice "ed25519:BBBBBBBBBB" *mac-info* :invalid-base64 t)))
       (fails (verify-sas-mac alice "ed25519:CCCCCCCCCC" *mac-info* mac)
              'vodozemac-verification-error :mac)
       (fails (verify-sas-mac alice "ed25519:BBBBBBBBBB" "other" mac)
              'vodozemac-verification-error :mac)
       (fails (verify-sas-mac alice "ed25519:BBBBBBBBBB" *mac-info* "%")
              'vodozemac-message-error :message-format)))))

(deftest one-key-exchange
  (with-handles ((sas (make-sas))
                 (other (make-sas)))
    (testing "a malformed key leaves the SAS open"
      (fails (establish-sas sas "foo") 'vodozemac-key-error :key-format)
      (ok (handle-open-p sas)))
    (close-handle (establish-sas sas (sas-public-key other)))
    (ng (handle-open-p sas))
    (fails (establish-sas sas (sas-public-key other)) 'vodozemac-closed-error :closed))
  (testing "a key that contributes nothing uses it up"
    (with-handles ((sas (make-sas)))
      (let ((zero (make-string 43 :initial-element #\A)))
        (fails (establish-sas sas zero) 'vodozemac-key-error :non-contributory-key)
        (ng (handle-open-p sas))
        (fails (establish-sas sas zero) 'vodozemac-closed-error :closed)))))
