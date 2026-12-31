(in-package #:cl-stack-vodozemac/tests)

(deftest closing
  (let ((account (make-account)))
    (ok (handle-open-p account))
    (ok (eq t (close-handle account)))
    (ng (handle-open-p account))
    (ok (null (close-handle account)))
    (fails (account-ed25519-key account) 'vodozemac-closed-error :closed)
    (fails (pickle account (filled 32 0)) 'vodozemac-closed-error :closed)))

(deftest with-handles-closes
  (let (first-handle second-handle)
    (ok (eq :out (catch 'out
                   (with-handles ((a (make-account))
                                  (b (make-group-session)))
                     (setf first-handle a second-handle b)
                     (throw 'out :out)))))
    (ng (handle-open-p first-handle))
    (ng (handle-open-p second-handle))))

(deftest with-handles-refuses-what-is-no-handle
  (let ((first-handle nil)
        (entered nil))
    (fails (with-handles ((a (setf first-handle (make-account)))
                          (b :no-handle))
             (setf entered (list a b)))
           'vodozemac-argument-error :argument)
    (ng entered)
    (ng (handle-open-p first-handle)))
  (fails (close-handle :no-handle) 'vodozemac-argument-error :argument)
  (fails (handle-open-p nil) 'vodozemac-argument-error :argument))

(deftest bodies-with-declarations
  (let ((kept nil))
    (ok (equal '(43 5)
               (with-handles ((account (make-account))
                              ((unused more) (values (make-group-session) 5)))
                 (declare (type account account) (type integer more) (ignore unused))
                 (setf kept account)
                 (list (length (account-curve25519-key account)) more))))
    (ng (handle-open-p kept)))
  (let ((kept nil))
    (ok (= 14 (with-wiped-octets ((a (filled 2 3))
                                  (b (filled 2 4)))
                (declare (type octets a b))
                (setf kept a)
                (+ (reduce #'+ a) (reduce #'+ b)))))
    (ok (every #'zerop kept))))

(deftest another-kind-of-handle
  (with-handles ((account (make-account)))
    (fails (olm-encrypt account "x") 'vodozemac-argument-error :argument)
    (fails (sas-public-key account) 'vodozemac-argument-error :argument)
    (fails (account-ed25519-key 42) 'vodozemac-argument-error :argument)))

(deftest secrets-are-not-shown
  (let* ((secret (map '(vector (unsigned-byte 8)) #'char-code "sekrit-sekrit"))
         (printed (with-output-to-string (stream)
                    (flet ((show (function)
                             (handler-case (funcall function)
                               (error (condition)
                                 (format stream "~A ~:*~S~%" condition)
                                 (dolist (reader '(vodozemac-error-operation vodozemac-error-code
                                                   vodozemac-argument-error-detail))
                                   (when (or (typep condition 'vodozemac-argument-error)
                                             (not (eq reader 'vodozemac-argument-error-detail)))
                                     (format stream "~S~%" (funcall reader condition))))))))
                      (show (lambda () (ed25519-sign secret "x")))
                      (show (lambda () (ed25519-sign "sekrit-sekrit" "x")))
                      (show (lambda () (make-inbound-group-session "sekrit-sekrit")))
                      (show (lambda () (make-inbound-group-session secret)))
                      (show (lambda () (unpickle :account "sekrit-sekrit" (filled 32 0))))
                      (show (lambda () (olm-encrypt secret secret)))
                      (show (lambda () (group-encrypt nil (list "sekrit"))))))))
    (ok (= 7 (count-if (lambda (start) (search "#<" printed :start2 start :end2 (+ start 2)))
                       (loop for i below (1- (length printed)) collect i))))
    (ng (search "sekrit" printed))
    (ng (search "115 101" printed))))

(deftest wiping
  (let (kept)
    (with-wiped-octets ((secret (generate-ed25519-secret)))
      (setf kept secret)
      (ok (notevery #'zerop secret)))
    (ok (every #'zerop kept))))

(deftest arguments-of-other-vector-types
  (with-group (sender receiver)
    (dolist (plaintext (list (vector 104 105)
                             (make-array 2 :element-type '(unsigned-byte 8) :adjustable t
                                           :initial-contents '(104 105))))
      (ok (equal "hi" (text (group-decrypt receiver (group-encrypt sender plaintext))))))
    (fails (group-encrypt sender (vector 1 256)) 'vodozemac-argument-error :argument)))

(deftest one-session-in-many-threads
  (with-group (sender receiver)
    (let* ((threads (loop repeat 4
                          collect (concurrency-protocol:make-thread
                                   (lambda ()
                                     (loop repeat 50 collect (group-encrypt sender "x"))))))
           (messages (loop for thread in threads
                           append (concurrency-protocol:join-thread thread)))
           (indexes (loop for message in messages
                          collect (nth-value 1 (group-decrypt receiver message)))))
      (ok (equal (loop for i below 200 collect i) (sort indexes #'<))))))

(deftest dropped-handles
  ;; Their finalizers run at some time, on some thread, and must do no harm.
  (loop repeat 200 do (make-account))
  (trivial-garbage:gc :full t)
  (with-handles ((account (make-account)))
    (ok (= 43 (length (account-ed25519-key account))))))

(deftest a-temporary-handle-is-not-freed-in-use
  ;; Nothing but the call holds these handles, and the call is long enough for a garbage
  ;; collection on another thread to fall into it.
  (let* ((plaintext (filled 2000000 7))
         (done nil)
         (collector (concurrency-protocol:make-thread
                     (lambda ()
                       ;; The pause lets the other thread run between two collections.
                       (loop until done
                             do (trivial-garbage:gc :full t)
                                (sleep 0.005))))))
    (unwind-protect
         (ok (loop repeat 20
                   always (< 2000000 (length (group-encrypt (make-group-session) plaintext)))))
      (setf done t)
      (concurrency-protocol:join-thread collector))))
