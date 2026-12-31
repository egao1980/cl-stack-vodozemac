(in-package #:cl-stack-vodozemac/tests)

(defparameter *pickle-key* (filled 32 7))

(deftest account-pickle
  (with-handles ((account (make-account)))
    (generate-one-time-keys account 2)
    (generate-fallback-key account)
    (with-handles ((copy (unpickle :account (pickle account *pickle-key*) *pickle-key*)))
      (ok (equal (account-ed25519-key account) (account-ed25519-key copy)))
      (ok (equal (account-curve25519-key account) (account-curve25519-key copy)))
      (ok (equal (account-one-time-keys account) (account-one-time-keys copy)))
      (ok (equal (account-fallback-key account) (account-fallback-key copy)))
      (ok (equal (account-sign account "x") (account-sign copy "x"))))))

(deftest session-pickles
  (with-sessions (alice bob outbound inbound)
    (with-handles ((outbound-copy (unpickle :olm-session (pickle outbound *pickle-key*) *pickle-key*))
                   (inbound-copy (unpickle :olm-session (pickle inbound *pickle-key*) *pickle-key*)))
      (ok (equal (session-id outbound) (session-id outbound-copy)))
      (ok (equal "on" (send outbound-copy inbound-copy "on")))
      (ok (equal "and on" (send inbound-copy outbound-copy "and on")))))
  (with-group (sender receiver)
    (group-encrypt sender "0")
    (with-handles ((sender-copy (unpickle :group-session (pickle sender *pickle-key*) *pickle-key*))
                   (receiver-copy (unpickle :inbound-group-session (pickle receiver *pickle-key*)
                                            *pickle-key*)))
      (ok (= 1 (group-session-message-index sender-copy)))
      (ok (equal "1" (text (group-decrypt receiver-copy (group-encrypt sender-copy "1")))))
      (ok (eq :equal (compare-inbound-group-sessions receiver receiver-copy))))))

(deftest pickle-refusals
  (with-handles ((account (make-account)))
    (let ((text (pickle account *pickle-key*)))
      (fails (unpickle :account text (filled 32 8)) 'vodozemac-pickle-error :pickle-key)
      (fails (unpickle :account (changed text 30) *pickle-key*) 'vodozemac-pickle-error :pickle-key)
      (fails (unpickle :account "%" *pickle-key*) 'vodozemac-pickle-error :pickle-format)
      (testing "the pickle of something else"
        (fails (unpickle :olm-session text *pickle-key*) 'vodozemac-pickle-error :pickle-format))
      (fails (unpickle :key text *pickle-key*) 'vodozemac-argument-error :argument)
      (fails (unpickle :account text (filled 31 7)) 'vodozemac-argument-error :argument)
      (fails (pickle account "a string of thirty-two characters")
             'vodozemac-argument-error :argument))))

(deftest what-has-no-pickle
  (with-handles ((sas (make-sas)))
    (fails (pickle sas *pickle-key*) 'vodozemac-argument-error :argument))
  (fails (pickle :account *pickle-key*) 'vodozemac-argument-error :argument))

;;; libolm

;; tests/test_session.cpp of libolm (Apache-2.0), "V1 session pickle".
(defparameter *libolm-session*
  "wkEpwMgiAqD7B1/Lw2cKYYDcUZVOd9QHes7ZroWxr/Rp/nWEAySgRsIu/a54YhO67rwitrLpos7tFxxK9IZ7pKB1qrR1coVWIt78V9lp9WgmBAvxHBSY+tu1lkL/JjLi963/yFdPancZ+WHMVfaKlV3gWGpo7EfNK6qAOxI1Ea/eCsE2sYrsHEDvLLGlKAA9E56rmmoe2w6TKzsQjsZM2/XT2eJ82EgMO9pL02iLElXWmGNv72Ut7DouR0pQIT50HIEEKcFxYcoTb3WCfJD76CoesE4kx+TA6d45Xu1bwQNNkTGF+nCCu/GmKY+sECXbz9U6WhxG0YdF9Z4T8YkWYAgpKNS0FWRV")

;; tests/test_olm.cpp of libolm, "Old account unpickle test": libolm refuses it too.
(defparameter *libolm-old-account*
  "x3h9er86ygvq56pM1yesdAxZou4ResPQC9Rszk/fhEL9JY/umtZ2N/foL/SUgVXSv0IxHHZTafYjDdzJU9xr8dQeBoOTGfV9E/lCqDGBnIlu7SZndqjEKXtzGyQr4sP4K/A/8TOu9iK2hDFszy6xETiousHnHgh2ZGbRUh4pQx+YMm8ZdNZeRnwFGLnrWyf9O5TmXua1FcU")

(deftest a-session-of-libolm
  (let ((key (encode-utf-8 "secret_key")))
    (with-handles ((session (unpickle :olm-session *libolm-session* key :libolm t)))
      (ok (= 43 (length (session-id session))))
      (ok (stringp (nth-value 1 (olm-encrypt session "x")))))
    (fails (unpickle :olm-session *libolm-session* (encode-utf-8 "other") :libolm t)
           'vodozemac-pickle-error :pickle-key)
    ;; Found by the version, all that such a pickle says of itself.
    (fails (unpickle :account *libolm-session* key :libolm t)
           'vodozemac-pickle-error :pickle-version)))

;; What a libolm pickle says of itself is a version, and two kinds share version 1.
(deftest libolm-pickles-as-every-kind
  (let ((versions '((:account . 4) (:olm-session . 1) (:group-session . 1)
                    (:inbound-group-session . 2)))
        (vectors (cons (list "libolm's own session" 1 :olm-session *libolm-session*
                             (encode-utf-8 "secret_key"))
                       (loop for (name version kind text) in (fixture-rows "libolm.tsv")
                             collect (list name (parse-integer version)
                                           (intern (string-upcase kind) :keyword) text
                                           (encode-utf-8 "test only"))))))
    (ok (= 12 (length vectors)))
    (loop for (name version true-kind text key) in vectors
          do (loop for (kind . kind-version) in versions
                   for expected = (cond ((/= version kind-version) :pickle-version)
                                        ((eq kind true-kind) :none)
                                        (t :pickle-format))
                   do (ok (eq expected
                              (code-of (lambda ()
                                         (close-handle (unpickle kind text key :libolm t)))))
                          (format nil "~A as ~(~A~): ~(~A~)" name kind expected))))))

(deftest an-account-for-libolm-and-back
  (with-handles ((account (make-account)))
    (generate-one-time-keys account 2)
    (let ((key (encode-utf-8 "any length")))
      (with-handles ((copy (unpickle :account (pickle-libolm account key) key :libolm t)))
        (ok (equal (account-ed25519-key account) (account-ed25519-key copy)))
        (ok (equal (mapcar #'cdr (account-one-time-keys account))
                   (mapcar #'cdr (account-one-time-keys copy))))
        (ok (equal (account-sign account "x") (account-sign copy "x")))))))

(deftest an-empty-key-for-libolm
  (with-handles ((account (make-account)))
    (fails (pickle-libolm account (filled 0 0)) 'vodozemac-argument-error :argument))
  (fails (unpickle :account *libolm-old-account* (filled 0 0) :libolm t)
         'vodozemac-argument-error :argument))
