(ns skilj.encryption-test
  "Unit tests for skilj.encryption keyring creation, locking, and rotation
  version bounds without starting a database."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [skilj.encryption :as enc])
  (:import (java.io File IOException)
           (java.nio.file FileAlreadyExistsException FileSystemException Files LinkOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.util Arrays)))

(defn- delete-tree! [^File f]
  (when (and (.isDirectory f) (not (Files/isSymbolicLink (.toPath f))))
    (run! delete-tree! (.listFiles f)))
  (Files/deleteIfExists (.toPath f)))

(defn- with-temp-dir [label f]
  (let [dir (.toFile (Files/createTempDirectory label (make-array FileAttribute 0)))]
    (try (f dir)
         (finally (delete-tree! dir)))))

(defn- posix-mode [^File f]
  (PosixFilePermissions/toString
   (Files/getPosixFilePermissions (.toPath f) (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))))

(defn- error-info [f]
  (try (f) nil
       (catch clojure.lang.ExceptionInfo e e)))

(defn- hex-of [b]
  (apply str (repeat 32 (format "%02x" (bit-and b 0xff)))))

(defn- write-seeded-keyring! [^File file version]
  (spit file
        (str "{\n  \"versions\": [\n"
             "    {\n      \"version\": " version ",\n"
             "      \"key\": \"" (hex-of 0x11) "\"\n    }\n"
             "  ],\n  \"min_decryption_version\": " version "\n}")
        :encoding "UTF-8"))

(deftest write-keyring-creates-owner-only-and-cleans-up-on-failure
  (with-temp-dir "skilj-write-keyring"
    (fn [dir]
      (let [ring (#'enc/new-keyring (byte-array 32 (byte 1)))]
        (testing "refuses a pre-planted symlink at the temporary file path (CREATE_NEW)"
          (let [sub (doto (io/file dir "symlink-tmp") .mkdirs)
                target (io/file sub "master.json")
                victim (io/file sub "victim.txt")
                fixed-hex (apply str (repeat 16 "42"))
                planted (io/file sub (str "master.json.tmp." fixed-hex))]
            (spit victim "victim-contents" :encoding "UTF-8")
            (Files/createSymbolicLink (.toPath planted) (.toPath victim) (make-array FileAttribute 0))
            (let [thrown (with-redefs [enc/random-bytes (fn [n] (byte-array n (byte 0x42)))]
                           (try
                             (#'enc/write-keyring! target ring)
                             nil
                             (catch Throwable t t)))]
              (is (instance? FileAlreadyExistsException thrown)
                  (str "expected FileAlreadyExistsException, got " (pr-str thrown)))
              (is (= "victim-contents" (slurp victim :encoding "UTF-8")))
              (is (not (.exists target))))))
        (testing "creates owner-only keyring files without spit and leaves no temporary files"
          (let [sub (doto (io/file dir "owner-only") .mkdirs)
                target (io/file sub "master.json")]
            (with-redefs-fn {#'clojure.core/spit (fn [& _] (throw (ex-info "spit must not be used" {})))}
              #(#'enc/write-keyring! target ring))
            (is (.exists target))
            (is (= "rw-------" (posix-mode target)))
            (is (empty? (filter #(str/includes? ^String % ".tmp.") (.list sub))))))
        (testing "removes temporary files when moving into place fails"
          (let [sub (doto (io/file dir "move-fail") .mkdirs)
                target (doto (io/file sub "master.json") .mkdirs)
                keep (io/file target "keep.txt")]
            (spit keep "keep" :encoding "UTF-8")
            (let [thrown (try
                           (#'enc/write-keyring! target ring)
                           nil
                           (catch Throwable t t))]
              (is (some? thrown) "moving a file over a non-empty directory must fail")
              (is (empty? (filter #(str/includes? ^String % ".tmp.") (.list sub))))
              (is (= "keep" (slurp keep :encoding "UTF-8"))))))))))

(deftest key-file-provider-create-holds-key-file-lock
  (with-temp-dir "skilj-key-file-lock"
    (fn [dir]
      (let [file (io/file dir "master.json")
            provider (enc/key-file-provider (.getPath file))]
        ((:delete provider))
        (is (not (.exists file)))
        (let [entered (promise)
              fut (locking @#'enc/key-file-lock
                    (let [f (future
                              (deliver entered true)
                              ((:create provider)))]
                      (is (true? (deref entered 5000 false)))
                      (is (= ::blocked (deref f 100 ::blocked))
                          "create must wait for key-file-lock before checking or writing")
                      f))]
          (is (true? (deref fut 5000 ::timeout)))
          (is (.exists file))
          (is (= "rw-------" (posix-mode file))))
        (testing "calling create when the key file already exists returns false and preserves bytes"
          (let [existing (Files/readAllBytes (.toPath file))]
            (is (false? ((:create provider))))
            (is (Arrays/equals existing (Files/readAllBytes (.toPath file))))))))))

(deftest keyring-rotate-refuses-past-int-max
  (with-temp-dir "skilj-rotate-max"
    (fn [dir]
      (testing "direct 1-arg keyring-rotate refuses at Integer/MAX_VALUE"
        (let [ring {"versions" [{"version" Integer/MAX_VALUE "key" (hex-of 0x22)}]
                    "min_decryption_version" Integer/MAX_VALUE}
              e (error-info #(#'enc/keyring-rotate ring))]
          (is (some? e))
          (is (= :encryption-key-provider-refused (:skilj/error (ex-data e))))
          (is (str/includes? (ex-message e) "cannot rotate past version 2147483647"))))
      (testing "key-file-provider rotates to 2147483647 and refuses further rotation without modifying the file"
        (let [file (io/file dir "master.json")]
          (write-seeded-keyring! file (dec Integer/MAX_VALUE))
          (let [provider (enc/key-file-provider (.getPath file))]
            (is (= {:latest 2147483646 :min-decryption 2147483646} ((:versions provider))))
            (is (= 2147483647 ((:rotate provider))))
            (is (= {:latest 2147483647 :min-decryption 2147483646} ((:versions provider))))
            (let [before (slurp file :encoding "UTF-8")
                  e (error-info #((:rotate provider)))]
              (is (some? e))
              (is (= :encryption-key-provider-refused (:skilj/error (ex-data e))))
              (is (str/includes? (ex-message e) "cannot rotate past version 2147483647"))
              (is (= {:latest 2147483647 :min-decryption 2147483646} ((:versions provider))))
              (is (= before (slurp file :encoding "UTF-8")))))))
      (testing "in-memory-provider refuses rotation past Integer/MAX_VALUE without mutating versions"
        (let [provider (enc/in-memory-provider)
              e (with-redefs-fn {#'enc/keyring-latest (constantly Integer/MAX_VALUE)}
                  #(error-info (fn [] ((:rotate provider)))))]
          (is (some? e))
          (is (= :encryption-key-provider-refused (:skilj/error (ex-data e))))
          (is (str/includes? (ex-message e) "cannot rotate past version 2147483647"))
          (is (= {:latest 1 :min-decryption 1} ((:versions provider)))))))))

(deftest create-keyring-refuses-existing-and-falls-back-on-fs-exception
  (with-temp-dir "skilj-create-keyring"
    (fn [dir]
      (let [ring (#'enc/new-keyring (byte-array 32 (byte 3)))]
        (testing "does not overwrite an already-existing file (concurrent create)"
          (let [sub (doto (io/file dir "existing") .mkdirs)
                target (io/file sub "master.json")
                sentinel (.getBytes "rust-skilj-keyring" "UTF-8")]
            (Files/write (.toPath target) sentinel (make-array java.nio.file.OpenOption 0))
            (is (false? (#'enc/create-keyring! target ring)))
            (is (Arrays/equals sentinel (Files/readAllBytes (.toPath target))))
            (is (empty? (filter #(str/includes? ^String % ".tmp.") (.list sub))))))
        (testing "falls back to non-replacing Files/move of fsynced temp file on FileSystemException"
          (let [sub (doto (io/file dir "fs-fallback") .mkdirs)
                target (io/file sub "master.json")
                existing (io/file sub "existing.json")
                sentinel (.getBytes "existing-keyring" "UTF-8")
                orig-write @#'enc/write-owner-only-file!]
            (Files/write (.toPath existing) sentinel (make-array java.nio.file.OpenOption 0))
            (with-redefs-fn {#'enc/create-hard-link!
                             (fn [_ _] (throw (FileSystemException. "hard links not supported")))
                             #'enc/write-owner-only-file!
                             (fn [path content]
                               (when (#{(.toPath target) (.toPath existing)} path)
                                 (throw (ex-info "must publish temp file via move, not write final path directly"
                                                 {:path (str path)})))
                               (orig-write path content))}
              (fn []
                (is (true? (#'enc/create-keyring! target ring)))
                (is (= "rw-------" (posix-mode target)))
                (is (str/includes? (slurp target :encoding "UTF-8") "\"min_decryption_version\": 1"))
                (is (false? (#'enc/create-keyring! existing ring)))
                (is (Arrays/equals sentinel (Files/readAllBytes (.toPath existing))))))
            (is (empty? (filter #(str/includes? ^String % ".tmp.") (.list sub))))))
        (testing "logs and ignores temp unlink failures after link or duplicate refusal"
          (let [sub (doto (io/file dir "unlink-fail") .mkdirs)
                target (io/file sub "master.json")
                existing (io/file sub "existing.json")
                sentinel (.getBytes "existing-keyring" "UTF-8")]
            (Files/write (.toPath existing) sentinel (make-array java.nio.file.OpenOption 0))
            (with-redefs-fn {#'enc/delete-if-exists!
                             (fn [_] (throw (IOException. "unlink failed")))}
              (fn []
                (is (true? (#'enc/create-keyring! target ring)))
                (is (= "rw-------" (posix-mode target)))
                (is (str/includes? (slurp target :encoding "UTF-8") "\"min_decryption_version\": 1"))
                (is (false? (#'enc/create-keyring! existing ring)))
                (is (Arrays/equals sentinel (Files/readAllBytes (.toPath existing))))))))))))
