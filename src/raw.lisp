(in-package #:cl-stack-vodozemac)

;;; The C ABI of shim/src/lib.rs, one to one: vz_foo_bar is %FOO-BAR. The rules of
;;; every function are at the top of that file.

(defconstant +abi-version+ 2
  "ABI_VERSION of shim/src/lib.rs.")

(defmacro define-raw (name &rest parameters)
  "The function NAME of the shim, which returns a status. A parameter is a pointer,
or (NAME TYPE), or :IN (pointer, length), or :OUT (pointer, capacity, pointer to the
length). :IN and :OUT parameters are named after their position."
  (let ((lisp-name (intern (concatenate 'string "%" (substitute #\- #\_ (string-upcase (subseq name 3))))
                           '#:cl-stack-vodozemac))
        (index -1))
    (flet ((numbered (word)
             (intern (format nil "~A-~D" word index) '#:cl-stack-vodozemac)))
      `(cffi:defcfun (,name ,lisp-name) :int32
         ,@(loop for parameter in parameters
                 do (incf index)
                 append (case parameter
                          (:in `((,(numbered 'in) :pointer) (,(numbered 'in-length) :size)))
                          (:out `((,(numbered 'out) :pointer) (,(numbered 'capacity) :size)
                                  (,(numbered 'out-length) :pointer)))
                          (t (if (consp parameter)
                                 (list parameter)
                                 `((,parameter :pointer))))))))))

(cffi:defcfun ("vz_abi_version" %abi-version) :uint32)
(define-raw "vz_version" :out)

(define-raw "vz_ed25519_generate" :out)
(define-raw "vz_ed25519_public_key" :in :out)
(define-raw "vz_ed25519_sign" :in :in :out)
(define-raw "vz_ed25519_verify" :in :in :in)
(define-raw "vz_curve25519_generate" :out)
(define-raw "vz_curve25519_public_key" :in :out)
(define-raw "vz_curve25519_diffie_hellman" :in :in :out)

(cffi:defcfun ("vz_account_free" %account-free) :void (handle :pointer))
(define-raw "vz_account_new" new)
(define-raw "vz_account_ed25519_key" handle :out)
(define-raw "vz_account_curve25519_key" handle :out)
(define-raw "vz_account_one_time_keys" handle :out)
(define-raw "vz_account_fallback_key" handle :out)
(define-raw "vz_account_max_one_time_keys" handle number)
(define-raw "vz_account_stored_one_time_keys" handle number)
(define-raw "vz_account_forget_fallback_key" handle number)
(define-raw "vz_account_sign" handle :in :out)
(define-raw "vz_account_generate_one_time_keys" handle (count :size) dropped)
(define-raw "vz_account_generate_fallback_key" handle :out)
(define-raw "vz_account_mark_keys_as_published" handle)
(define-raw "vz_account_outbound_session" handle :in :in new)
(define-raw "vz_account_inbound_session" handle :in :in new :out)
(define-raw "vz_account_pickle" handle :in :out)
(define-raw "vz_account_unpickle" :in :in new)
(define-raw "vz_account_pickle_libolm" handle :in :out)
(define-raw "vz_account_unpickle_libolm" :in :in new)

(cffi:defcfun ("vz_session_free" %session-free) :void (handle :pointer))
(define-raw "vz_session_id" handle :out)
(define-raw "vz_session_has_received_message" handle number)
(define-raw "vz_session_encrypt" handle :in message-type :out)
(define-raw "vz_session_decrypt" handle (message-type :uint32) :in :out)
(define-raw "vz_session_pickle" handle :in :out)
(define-raw "vz_session_unpickle" :in :in new)
(define-raw "vz_session_unpickle_libolm" :in :in new)
(define-raw "vz_pre_key_message_info" :in :out)

(cffi:defcfun ("vz_group_session_free" %group-session-free) :void (handle :pointer))
(define-raw "vz_group_session_new" new)
(define-raw "vz_group_session_id" handle :out)
(define-raw "vz_group_session_message_index" handle number)
(define-raw "vz_group_session_key" handle :out)
(define-raw "vz_group_session_key_base64" handle :out)
(define-raw "vz_group_session_encrypt" handle :in :out)
(define-raw "vz_group_session_pickle" handle :in :out)
(define-raw "vz_group_session_unpickle" :in :in new)
(define-raw "vz_group_session_unpickle_libolm" :in :in new)

(cffi:defcfun ("vz_inbound_group_session_free" %inbound-group-session-free) :void
  (handle :pointer))
(define-raw "vz_inbound_group_session_new" :in (base64 :uint32) new)
(define-raw "vz_inbound_group_session_import" :in (base64 :uint32) new)
(define-raw "vz_inbound_group_session_copy" handle new)
(define-raw "vz_inbound_group_session_id" handle :out)
(define-raw "vz_inbound_group_session_first_known_index" handle number)
(define-raw "vz_inbound_group_session_decrypt" handle :in message-index :out)
(define-raw "vz_inbound_group_session_export" handle (index :uint32) (base64 :uint32) :out)
(define-raw "vz_inbound_group_session_advance" handle (index :uint32) advanced)
(define-raw "vz_inbound_group_session_compare" handle other ordering)
(define-raw "vz_inbound_group_session_merge" handle other new)
(define-raw "vz_inbound_group_session_pickle" handle :in :out)
(define-raw "vz_inbound_group_session_unpickle" :in :in new)
(define-raw "vz_inbound_group_session_unpickle_libolm" :in :in new)

(cffi:defcfun ("vz_sas_free" %sas-free) :void (handle :pointer))
(define-raw "vz_sas_new" new)
(define-raw "vz_sas_public_key" handle :out)
(define-raw "vz_sas_establish" handle :in new)

(cffi:defcfun ("vz_established_sas_free" %established-sas-free) :void (handle :pointer))
(define-raw "vz_established_sas_our_key" handle :out)
(define-raw "vz_established_sas_their_key" handle :out)
(define-raw "vz_established_sas_bytes" handle :in (count :size) :out)
(define-raw "vz_established_sas_short" handle :in emoji decimals)
(define-raw "vz_established_sas_mac" handle :in :in (invalid-base64 :uint32) :out)
(define-raw "vz_established_sas_verify_mac" handle :in :in :in)
