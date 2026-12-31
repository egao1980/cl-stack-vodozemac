(defsystem "cl-stack-vodozemac"
  ;; vodozemac's version, then the revision of this package.
  :version "0.12.0.1"
  :description "Olm, Megolm and SAS for Matrix end-to-end encryption: CFFI binding and native overlays for vodozemac"
  :author "Nikolai Matiushev"
  :license "MIT"
  :defsystem-depends-on ("asdf-native")
  :depends-on ("cffi" "trivial-garbage" "concurrency-protocol" "encoding-protocol")
  :serial t
  :pathname "src"
  :components ((:file "package")
               ;; $CL_STACK_VODOZEMAC_NATIVE, native/ (overlay), lib/<os>-<arch>/ (checkout).
               ;; Not optional: without the library there is nothing here.
               (:native-library "vodozemac_shim" :env "CL_STACK_VODOZEMAC_NATIVE")
               (:file "conditions")
               (:file "raw")
               (:file "handle")
               (:file "keys")
               (:file "olm")
               (:file "megolm")
               (:file "pickle")
               (:file "sas"))
  :in-order-to ((test-op (test-op "cl-stack-vodozemac/tests")))
  ;; Overlays: lib/<os>-<arch>/ per platform, from the :native-library component.
  :properties (:cl-repo (:provides ("cl-stack-vodozemac"))))

(defsystem "cl-stack-vodozemac/tests"
  :depends-on ("cl-stack-vodozemac" "concurrency-protocol" "encoding-protocol" "trivial-garbage"
               (:version "rove" "0.15.1"))
  :pathname "tests"
  :serial t
  :components ((:file "package")
               (:file "support")
               (:file "keys-test")
               (:file "olm-test")
               (:file "megolm-test")
               (:file "sas-test")
               (:file "pickle-test")
               (:file "handle-test")
               (:file "python-test"))
  :perform (test-op (o c)
                    (unless (symbol-call :rove :run c)
                      (error "tests failed for ~A" (component-name c)))))

(defsystem "cl-stack-vodozemac/parity"
  ;; Run by hand: it starts Python through uv. See tests/parity/README.md.
  :depends-on ("cl-stack-vodozemac" "encoding-protocol" "process-protocol" "process-backend-uiop")
  :pathname "tests/parity"
  :components ((:file "parity")))
