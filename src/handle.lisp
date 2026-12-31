(in-package #:cl-stack-vodozemac)

;;; Memory that is wiped, native objects with an owner, and the calls between the
;;; two. A failure is signalled after the lock of the handle is released, so a
;;; handler may use the same handle.

;;; --- octets

(deftype octets (&optional (length '*))
  "What this package returns for octets."
  `(simple-array (unsigned-byte 8) (,length)))

(defun wipe-octets (octets)
  "Overwrite the vector OCTETS with zeros and return it. A garbage collector that
moves objects may have left copies: this shortens the life of a secret, it does not
prove its end."
  (fill octets 0))

(eval-when (:compile-toplevel :load-toplevel :execute)
  (defun body-with-variables (variables body)
    "The form that runs BODY, whose declarations may be about VARIABLES, bound outside."
    (let ((declarations (loop while (typep (first body) '(cons (eql declare)))
                              collect (pop body))))
      (if declarations
          `(let ,(loop for variable in variables collect (list variable variable))
             ,@declarations
             ,@body)
          `(progn ,@body)))))

(defmacro with-wiped-octets (bindings &body body)
  "Run BODY with each VAR of BINDINGS, a list of (VAR FORM), bound in order to the octets
that FORM returns, and wipe them on any exit."
  (labels ((expand (more)
             (if (null more)
                 (body-with-variables (mapcar #'first bindings) body)
                 (destructuring-bind (var form) (first more)
                   `(let ((,var ,form))
                      (unwind-protect ,(expand (rest more))
                        (wipe-octets ,var)))))))
    (expand bindings)))

(defun wipe-foreign (pointer count)
  "Overwrite COUNT bytes at POINTER with zeros."
  (declare (type (integer 0 #.most-positive-fixnum) count))
  (dotimes (i count)
    (setf (cffi:mem-aref pointer :uint8 i) 0)))

(defmacro with-secret-memory ((pointer count) &body body)
  "Run BODY with POINTER bound to foreign memory of COUNT bytes, wiped and freed on any
exit."
  (let ((size (gensym "SIZE")))
    `(let* ((,size ,count)
            ;; never a zero-length allocation
            (,pointer (cffi:foreign-alloc :uint8 :count (max 1 ,size))))
       (unwind-protect (progn ,@body)
         (wipe-foreign ,pointer ,size)
         (cffi:foreign-free ,pointer)))))

(defun foreign-copy (pointer count)
  "Fresh octets of the COUNT bytes at POINTER."
  (declare (type (integer 0 #.most-positive-fixnum) count))
  (let ((octets (make-array count :element-type '(unsigned-byte 8))))
    (dotimes (i count octets)
      (setf (aref octets i) (cffi:mem-aref pointer :uint8 i)))))

(defun call-with-input (value function)
  "Call FUNCTION with a pointer to a foreign copy of VALUE, a string (as UTF-8) or
octets, and the length of it."
  (if (stringp value)
      (with-wiped-octets ((octets (encoding-protocol:encode-utf-8 value)))
        (call-with-input octets function))
      (let ((length (length value)))
        (with-secret-memory (pointer length)
          (if (typep value 'octets)
              (locally (declare (type octets value))
                (dotimes (i length)
                  (setf (cffi:mem-aref pointer :uint8 i) (aref value i))))
              (dotimes (i length)
                (setf (cffi:mem-aref pointer :uint8 i) (aref value i))))
          (funcall function pointer length)))))

(defmacro with-inputs (bindings &body body)
  "Run BODY with the POINTER and LENGTH of each ((POINTER LENGTH) VALUE) of BINDINGS
bound to a foreign copy of VALUE."
  (if (null bindings)
      `(progn ,@body)
      (destructuring-bind (((pointer length) value) &rest more) bindings
        `(call-with-input ,value (lambda (,pointer ,length)
                                   (with-inputs ,more ,@body))))))

;;; --- arguments

(defun octet-vector-p (value)
  (and (vectorp value)
       (or (typep value '(array (unsigned-byte 8) (*)))
           (every (lambda (element) (typep element '(unsigned-byte 8))) value))))

(defun check-text (operation name value)
  "VALUE when it is a string."
  (if (stringp value)
      value
      (refuse operation "~A must be a string, not a ~(~S~)" name (kind-of value))))

(defun check-data (operation name value)
  "VALUE when it is a string or a vector of octets."
  (if (or (stringp value) (octet-vector-p value))
      value
      (refuse operation "~A must be a string or a vector of octets, not a ~(~S~)"
              name (kind-of value))))

(defun check-secret (operation name value &optional length)
  "VALUE when it is a vector of octets, of LENGTH or, when that is not given, not empty."
  (cond ((or (stringp value) (not (octet-vector-p value)))
         (refuse operation "~A must be a vector of octets, not a ~(~S~)" name (kind-of value)))
        ((and length (/= length (length value)))
         (refuse operation "~A must have ~D octets, not ~D" name length (length value)))
        ((zerop (length value))
         (refuse operation "~A must not be empty" name))
        (t value)))

(defun check-number (operation name value limit)
  "VALUE when it is an integer from 0 to LIMIT."
  (if (typep value `(integer 0 ,limit))
      value
      (refuse operation "~A must be an integer from 0 to ~D" name limit)))

(defun kind-of (value)
  "The class name of VALUE, which says nothing of what is in it."
  (class-name (class-of value)))

;;; --- handles

(defclass handle ()
  ((pointer :initarg :pointer :accessor handle-pointer)
   (lock :initform (concurrency-protocol:make-lock :name "vodozemac handle")
         :reader handle-lock))
  (:documentation "A native object owned by Lisp. CLOSE-HANDLE frees it, and the library
wipes the keys in it; a handle that is dropped is freed after a garbage collection,
at no known time."))

(defclass account (handle) ()
  (:documentation "The identity of a device: its long-term keys, one-time keys and
fallback key."))

(defclass olm-session (handle) ()
  (:documentation "An encrypted channel between two devices."))

(defclass group-session (handle) ()
  (:documentation "The sender's end of a Megolm session."))

(defclass inbound-group-session (handle) ()
  (:documentation "A receiver's end of a Megolm session."))

(defclass sas (handle) ()
  (:documentation "A short authentication string before the key exchange."))

(defclass established-sas (handle) ()
  (:documentation "A short authentication string after the key exchange."))

(defmethod print-object ((handle handle) stream)
  (print-unreadable-object (handle stream :type t :identity t)
    (write-string (if (handle-pointer handle) "open" "closed") stream)))

(defun free-function (class)
  "The function that frees the pointer of a handle of CLASS."
  (ecase class
    (account #'%account-free)
    (olm-session #'%session-free)
    (group-session #'%group-session-free)
    (inbound-group-session #'%inbound-group-session-free)
    (sas #'%sas-free)
    (established-sas #'%established-sas-free)))

(defun own (class pointer)
  "A handle of CLASS that owns POINTER."
  (let ((free (free-function class))
        (handle (make-instance class :pointer pointer)))
    ;; The closure must not hold the handle.
    (trivial-garbage:finalize handle (lambda () (funcall free pointer)))
    handle))

(defun check-handle (operation value)
  "VALUE when it is a handle."
  (if (typep value 'handle)
      value
      (refuse operation "a handle is needed, not a ~(~S~)" (kind-of value))))

(defun close-handle (handle)
  "Free the native object of HANDLE. Returns T, or NIL when it was closed already."
  (check-handle 'close-handle handle)
  (concurrency-protocol:with-lock ((handle-lock handle))
    (let ((pointer (shiftf (handle-pointer handle) nil)))
      (when pointer
        (trivial-garbage:cancel-finalization handle)
        (funcall (free-function (class-name (class-of handle))) pointer)
        t))))

(defun handle-open-p (handle)
  "True until HANDLE is closed."
  (check-handle 'handle-open-p handle)
  (and (handle-pointer handle) t))

(defmacro with-handles (bindings &body body)
  "Run BODY with the variables of BINDINGS bound in order, and close their handles on
any exit, last first. A binding is (VAR FORM), or ((VAR MORE...) FORM) for a form with
several values, of which the first is the handle."
  (let ((bindings (loop for (variables form) in bindings
                        collect (list (if (listp variables) variables (list variables)) form))))
    (labels ((expand (more)
               (if (null more)
                   (body-with-variables (loop for (variables) in bindings append variables) body)
                   (destructuring-bind (variables form) (first more)
                     (let ((handle (gensym "HANDLE")))
                       `(multiple-value-bind ,variables ,form
                          ;; BODY may set the variable
                          (let ((,handle (check-handle 'with-handles ,(first variables))))
                            (unwind-protect ,(expand (rest more))
                              (close-handle ,handle)))))))))
      (expand bindings))))

(declaim (notinline keep-alive))

(defun keep-alive (object)
  "Do nothing. No compiler may drop a call of a NOTINLINE function, so OBJECT is reachable
until this one."
  (declare (ignore object))
  nil)

(defun call-with-pointer (operation handle class function)
  "Call FUNCTION with the pointer of HANDLE, alone with it, and return its values. A
handle that is not of CLASS never reaches the library."
  (unless (typep handle class)
    (refuse operation "the handle must be of type ~(~A~), not a ~(~S~)" class (kind-of handle)))
  (let ((values nil)
        (open nil))
    (concurrency-protocol:with-lock ((handle-lock handle))
      (let ((pointer (handle-pointer handle)))
        (when pointer
          (setf open t
                values (multiple-value-list (funcall function pointer)))
          ;; Without this a handle that the caller has dropped, a temporary, could be
          ;; finalized, and the object freed, while the library works on it.
          (keep-alive handle))))
    (if open
        (values-list values)
        (error 'vodozemac-closed-error :operation operation))))

(defmacro with-pointer ((pointer handle class operation) &body body)
  `(call-with-pointer ,operation ,handle ',class (lambda (,pointer) ,@body)))

;;; --- calls

(defun check-status (operation status &rest options)
  "Signal the STATUS-CONDITION of STATUS unless it is 0."
  (unless (zerop status)
    (error (apply #'status-condition operation status options))))

(defun call-for-octets (function &key (size 256))
  "Call FUNCTION with a buffer, its capacity and a pointer to the length, once more with
a larger one when it asks. Returns the status and the octets, or NIL after a failure."
  (cffi:with-foreign-object (length :size)
    (loop
      (with-secret-memory (buffer size)
        ;; A failure before the size was known leaves this.
        (setf (cffi:mem-ref length :size) 0)
        (let ((status (funcall function buffer size length))
              (needed (cffi:mem-ref length :size)))
          (cond ((zerop status) (return (values status (foreign-copy buffer needed))))
                ((and (= status 2) (> needed size)) (setf size needed))
                (t (return (values status nil)))))))))

(defun octets-text (octets)
  "The string of the ASCII in OCTETS, which are wiped."
  (prog1 (map 'string #'code-char octets)
    (wipe-octets octets)))

(defmacro octets-from ((operation &rest options) (out capacity length) call)
  "The octets that CALL, a raw call that returns a status, writes to OUT."
  (let ((status (gensym "STATUS")) (octets (gensym "OCTETS")))
    `(multiple-value-bind (,status ,octets)
         (call-for-octets (lambda (,out ,capacity ,length) ,call))
       (check-status ,operation ,status ,@options)
       ,octets)))

(defun handle-octets (operation handle class function)
  "The octets that the raw FUNCTION, called with a pointer and an output buffer, writes
about HANDLE."
  (multiple-value-bind (status octets)
      (call-with-pointer operation handle class
                         (lambda (pointer)
                           (call-for-octets (lambda (out capacity length)
                                              (funcall function pointer out capacity length)))))
    (check-status operation status)
    octets))

(defun handle-text (operation handle class function)
  "HANDLE-OCTETS as a string."
  (octets-text (handle-octets operation handle class function)))

(defun handle-number (operation handle class function type)
  "The number of TYPE that the raw FUNCTION writes about HANDLE."
  (cffi:with-foreign-object (number type)
    (check-status operation
                  (call-with-pointer operation handle class
                                     (lambda (pointer) (funcall function pointer number))))
    (cffi:mem-ref number type)))

(defun call-for-handle (operation class function)
  "The handle of CLASS that owns the pointer FUNCTION writes. FUNCTION returns a status."
  (cffi:with-foreign-object (new :pointer)
    (check-status operation (funcall function new))
    (own class (cffi:mem-ref new :pointer))))

(defun decrypted (operation status function)
  "What FUNCTION returns after a decryption that ended with STATUS 0. Otherwise the condition
of STATUS, with the restart USE-VALUE when it is a VODOZEMAC-DECRYPTION-ERROR: its value is
returned in place of the plaintext. Not for a closed handle or malformed text, so that a
handler for all errors cannot turn those into a message."
  (if (zerop status)
      (funcall function)
      (let ((condition (status-condition operation status :decrypting t)))
        (if (typep condition 'vodozemac-decryption-error)
            (restart-case (error condition)
              (use-value (value)
                :report "Return another value in place of the plaintext."
                :interactive (lambda ()
                               (format *query-io* "Value: ")
                               (force-output *query-io*)
                               (list (read *query-io*)))
                value))
            (error condition)))))

(defun vodozemac-version ()
  "The version of vodozemac in the native library, a string such as \"0.12.0\"."
  (octets-text (octets-from ('vodozemac-version) (out capacity length)
                 (%version out capacity length))))

;; The library is loaded by now. One of another build would be called wrongly.
(unless (eql (%abi-version) +abi-version+)
  (error "cl-stack-vodozemac: the native library has ABI ~D, this binding needs ~D."
         (%abi-version) +abi-version+))
