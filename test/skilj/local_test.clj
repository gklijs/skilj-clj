(ns skilj.local-test
  "Local mode (skilj.local), as skilj's own tests check it
  (skilj/src/local.rs and skilj/tests/local_mode.rs). The tests that start a
  server need PostgreSQL 19.0.0 installed in ~/.theseus/postgresql (skilj's
  or skilj-clj's first start installs it), or SKILJ_TEST_LOCAL_MODE set to let
  them install it; they don't run as root, where local mode runs the
  system's Postgres instead."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as shell]
            [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [org.httpkit.server :as http]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.doctor :as doctor]
            [skilj.json :as json]
            [skilj.local :as local]
            [skilj.local.install :as install]
            [skilj.mcp :as mcp]
            [wallet.core :as wallet])
  (:import (java.io ByteArrayInputStream ByteArrayOutputStream File StringWriter)
           (java.net ServerSocket)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files LinkOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)
           (java.security MessageDigest)
           (java.sql DriverManager SQLException)
           (java.util Properties)
           (java.util.zip GZIPOutputStream)))

;; --- scratch ---------------------------------------------------------------------------

(defn- scratch-dir
  "A new, empty directory for one test's files, on the real disk."
  ^File [label]
  (let [dir (io/file "target" "local-test" (str label "-" (subs (str (random-uuid)) 0 8)))]
    (.mkdirs dir)
    (.getAbsoluteFile dir)))

(defn- delete-tree! [^File f]
  (when (and (.isDirectory f) (not (Files/isSymbolicLink (.toPath f))))
    (run! delete-tree! (.listFiles f)))
  (Files/deleteIfExists (.toPath f)))

(defn- stop-left-running!
  "Stops a server a failed test left running on `data-dir`."
  [^File data-dir]
  (when (.exists (io/file data-dir "postmaster.pid"))
    (let [version (str/trim (slurp (io/file data-dir "PG_VERSION")))
          pg-ctl (io/file (install/installation-dir (if (= "18" version) "18.6.0" "19.0.0")) "bin" "pg_ctl")]
      (.waitFor (.start (ProcessBuilder. ^java.util.List [(str pg-ctl) "stop" "-D" (str data-dir) "-m" "immediate"]))))))

(defmacro ^:private with-scratch
  "Binds `dir` to a scratch directory, removed afterwards with any server a
  failing test left running in it."
  [[dir label] & body]
  `(let [~dir (scratch-dir ~label)]
     (try ~@body
          (finally
            (run! stop-left-running! (filter #(.isDirectory ^File %) (.listFiles ~dir)))
            (delete-tree! ~dir)))))

(def ^:private root? (delay (= "0" (str/trim (:out (shell/sh "id" "-u"))))))

(defn- local-mode?
  "Whether the tests that start a server run."
  []
  (and (not @root?)
       (or (.exists (install/installation-dir "19.0.0")) (some? (System/getenv "SKILJ_TEST_LOCAL_MODE")))))

(defmacro ^:private when-local-mode [& body]
  `(if (local-mode?)
     (do ~@body)
     (println "PostgreSQL 19.0.0 isn't installed in ~/.theseus (set SKILJ_TEST_LOCAL_MODE to install it); skipping local mode test")))

(defn- answers?
  "Whether the server behind `url` (postgresql://user:password@host:port/db)
  takes a connection and a query."
  [url]
  (try
    (let [{:keys [jdbc-url username password]} (db/parse-url url)
          props (doto (Properties.) (.setProperty "user" username))]
      (when password (.setProperty props "password" password))
      (with-open [conn (DriverManager/getConnection jdbc-url props)
                  st (.createStatement conn)
                  rs (.executeQuery st "SELECT 1")]
        (.next rs)))
    (catch SQLException _ false)))

(defn- query-one [url sql]
  (let [ds (db/datasource url)]
    (try (first (vals (first (db/query ds [sql]))))
         (finally (db/close-datasource ds)))))

(defn- cfg [^File data-dir database cleanup]
  {:data-dir data-dir :database database :cleanup cleanup})

(defn- kind [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e (:skilj.local/error (ex-data e)))))

(defn- hold-turn
  "Holds the data directory's turn, as another start or shutdown would."
  [data-dir]
  (#'local/take-turn data-dir))

(defn- release [turn] (#'local/release! turn))

(defmacro ^:private waiting? [fut]
  `(do (Thread/sleep 500) (not (realized? ~fut))))

(defn- mode [^File f]
  (PosixFilePermissions/toString (Files/getPosixFilePermissions (.toPath f) (make-array LinkOption 0))))

;; --- without a server ------------------------------------------------------------------

(deftest the-lock-file-is-the-whole-name-and-lock
  (is (= "/d/x.lock.lock" (str (local/lock-file "/d/x.lock"))))
  (is (= "/d/data.lock" (str (local/lock-file "/d/data/"))))
  (is (= "/d/data.v1.lock" (str (local/lock-file "/d/data.v1"))))
  (is (= "postgresql.lock" (str (local/lock-file "postgresql"))))
  (is (= "/d/data.lock" (str (local/lock-file "/d/./data")))))

(deftest the-password-and-key-files-replace-the-extension
  (is (= "/d/data.pgpass" (str (local/password-file "/d/data"))))
  (is (= "/d/data.pgpass" (str (local/password-file "/d/data.v1"))))
  (is (= "/d/.data.pgpass" (str (local/password-file "/d/.data"))))
  (is (= "/d/data.keys.json" (str (local/key-file "/d/data"))))
  (is (= "postgresql.keys.json" (str (local/key-file "postgresql")))))

(deftest the-config-comes-from-the-environment-or-is-refused
  (let [from (fn [vars] (local/config-from-env #(get vars %)))
        refusal (fn [vars] (try (from vars) nil (catch clojure.lang.ExceptionInfo e [(:skilj.local/error (ex-data e)) (ex-message e)])))]
    (is (= {:data-dir (local/default-data-dir) :port nil :database "skilj" :cleanup false} (from {})))
    (is (= {:data-dir (io/file "/x/data") :port 5433 :database "app_db-1" :cleanup true}
           (from {"SKILJ_LOCAL_DATA_DIR" "/x/data" "SKILJ_LOCAL_PORT" "5433" "SKILJ_LOCAL_DATABASE" "app_db-1"
                  "SKILJ_LOCAL_CLEANUP" "YES"})))
    (is (= 7 (:port (from {"SKILJ_LOCAL_PORT" "+7"}))))
    (is (false? (:cleanup (from {"SKILJ_LOCAL_CLEANUP" "off"}))))
    (is (= [:invalid-config "local Postgres: SKILJ_LOCAL_PORT=\"not-a-port\" is not valid"]
           (refusal {"SKILJ_LOCAL_PORT" "not-a-port"})))
    (is (= :invalid-config (first (refusal {"SKILJ_LOCAL_PORT" "70000"}))))
    (is (= [:invalid-config "local Postgres: SKILJ_LOCAL_CLEANUP=\"maybe\" is not valid"]
           (refusal {"SKILJ_LOCAL_CLEANUP" "maybe"})))
    (is (= [:invalid-database "local Postgres: database name \"a b\" must be ASCII letters, digits, '_' or '-'"]
           (refusal {"SKILJ_LOCAL_DATABASE" "a b"})))
    (testing "a hand-made config is checked too"
      (is (= :invalid-database (kind #(local/start! {:data-dir "/nowhere" :database "x;y"})))))))

(deftest passwords-are-random-kept-and-owner-only
  (with-scratch [dir "passwords"]
    (let [a (local/load-or-create-password (io/file dir "a.pgpass"))
          b (local/load-or-create-password (io/file dir "b.pgpass"))]
      (is (re-matches #"[0-9a-f]{64}" a) "256 bits, hex-encoded")
      (is (not= a b))
      (is (= a (local/load-or-create-password (io/file dir "a.pgpass"))))
      (is (= "rw-------" (mode (io/file dir "a.pgpass")))))
    (testing "an existing world-readable file is narrowed"
      (let [f (io/file dir "narrow.pgpass")]
        (spit f "existing-password\n")
        (Files/setPosixFilePermissions (.toPath f) (PosixFilePermissions/fromString "rw-r--r--"))
        (is (= "existing-password" (local/load-or-create-password f)))
        (is (= "rw-------" (mode f)))))
    (testing "an empty one is refused"
      (let [f (io/file dir "empty.pgpass")]
        (spit f "\n")
        (is (= :empty-password-file (kind #(local/load-or-create-password f))))))))

(deftest a-data-directory-with-trust-logins-is-refused
  (with-scratch [dir "hba"]
    (let [hba (io/file dir "pg_hba.conf")]
      (spit hba "# trust is mentioned in a comment only\nlocal all all peer\nhost all all 127.0.0.1/32 scram-sha-256\n")
      (is (nil? (#'local/refuse-trust-authentication! dir)))
      (spit hba "host all all 127.0.0.1/32 trust\n")
      (is (= :trust-authentication (kind #(#'local/refuse-trust-authentication! dir)))))))

(deftest the-utc-time-zone-is-checked-by-the-builds-layout
  (with-scratch [dir "tz"]
    (testing "a bundled time zone database needs its own UTC"
      (let [install (io/file dir "bundled")
            zones (io/file install "share" "timezone")
            system (io/file dir "system-zoneinfo")]
        (.mkdirs zones) (.mkdirs system) (spit (io/file system "UTC") "TZif")
        (let [[path fix] (#'local/missing-utc-zone install system)]
          (is (= (str (io/file zones "UTC")) path))
          (is (str/includes? fix "#263") fix))
        (spit (io/file zones "UTC") "TZif")
        (is (nil? (#'local/missing-utc-zone install system)))))
    (testing "any other build needs the system's"
      (let [install (io/file dir "plain")
            system (io/file dir "no-zoneinfo")]
        (.mkdirs (io/file install "share"))
        (let [[path fix] (#'local/missing-utc-zone install system)]
          (is (= (str (io/file system "UTC")) path))
          (is (str/includes? fix "tzdata") fix))
        (.mkdirs system) (spit (io/file system "UTC") "TZif")
        (is (nil? (#'local/missing-utc-zone install system)))))))

(deftest the-versions-are-pinned-per-major
  (is (= "19.0.0" (local/postgres-version)))
  (is (= "18.6.0" (#'local/pinned-version 18)) "18.6.1 drops its bundled UTC time zone (upstream #263)")
  (is (= "19.0.0" (#'local/pinned-version 19)))
  (is (nil? (#'local/pinned-version 17)))
  (is (nil? (#'local/pinned-version 20)))
  (with-scratch [dir "major"]
    (let [with (fn [content] (let [d (io/file dir (str (random-uuid)))] (.mkdirs d) (spit (io/file d "PG_VERSION") content) d))
          empty-dir (doto (io/file dir "none") .mkdirs)]
      (is (= "19.0.0" (#'local/version-for empty-dir)))
      (is (= "19.0.0" (#'local/version-for (io/file dir "missing"))))
      (is (= "18.6.0" (#'local/version-for (with "18\n"))))
      (is (= "19.0.0" (#'local/version-for (with "19\n"))))
      (doseq [found ["17\n" "" "garbage"]]
        (let [e (try (#'local/version-for (with found)) nil (catch clojure.lang.ExceptionInfo e e))]
          (is (= :unsupported-postgres-major (:skilj.local/error (ex-data e))) (pr-str found))
          (is (= (str/trim found) (:found (ex-data e))))))
      (let [unreadable (doto (io/file dir "unreadable") .mkdirs)]
        (.mkdirs (io/file unreadable "PG_VERSION"))
        (is (= :io (kind #(#'local/version-for unreadable))))))))

(deftest a-cleanup-removes-the-log-only-as-a-file
  (with-scratch [dir "log-dir"]
    (let [data-dir (io/file dir "data")
          sockets (io/file dir "data.sockets")
          log (io/file dir "data.log")]
      (is (true? (#'local/create-dir-exclusive! sockets)))
      (is (false? (#'local/create-dir-exclusive! sockets)) "not made twice")
      (.mkdirs log)
      (spit (io/file log "keep") "the application's")
      (is (false? (#'local/create-file-exclusive! log)))
      (let [made [[:dir sockets] [:file log]]
            files! (fn []
                     (.mkdirs (io/file data-dir "base"))
                     (spit (local/password-file data-dir) "secret")
                     (.mkdirs sockets)
                     (spit (io/file sockets ".s.PGSQL.5432.lock") ""))
            removed (fn [how]
                      (is (not (.exists data-dir)) (str how " kept the data directory"))
                      (is (not (.exists (local/password-file data-dir))) (str how " kept the password"))
                      (is (not (.exists sockets)) (str how " kept the socket directory"))
                      (is (.exists (io/file log "keep")) (str how " removed a log directory")))]
        (files!)
        (#'local/remove-local-files! data-dir made)
        (removed "a shutdown")
        (files!)
        (#'local/clean-up-failed-start! (cfg data-dir "skilj" true) true true made)
        (removed "a failed start")
        (delete-tree! log)
        (is (true? (#'local/create-file-exclusive! log)))
        (#'local/remove-local-files! data-dir made)
        (is (not (.exists log)))))))

;; --- installing ------------------------------------------------------------------------

(defn- tree
  "Every path under `dir`: its type, mode, link target or content digest, and
  link count."
  [^File dir]
  (let [root (.toPath dir)]
    (into (sorted-map)
          (for [^File f (file-seq dir) :when (not= f dir)
                :let [p (.toPath f) rel (str (.relativize root p))]]
            [rel (cond
                   (Files/isSymbolicLink p) [:link (str (Files/readSymbolicLink p))]
                   (.isDirectory f) [:dir (mode f)]
                   :else [:file (mode f) (Files/getAttribute p "unix:nlink" (make-array LinkOption 0))
                          (apply str (map #(format "%02x" %) (.digest (MessageDigest/getInstance "SHA-256") (Files/readAllBytes p))))])]))))

(defn- sample-tree!
  "A small install-like tree with what the theseus archives hold: long paths,
  hard links, symbolic links, executables."
  [^File top]
  (let [long-dir (io/file top "lib" (apply str (repeat 6 "a-rather-long-directory-name-")))
        bin (io/file top "bin")]
    (.mkdirs long-dir) (.mkdirs bin) (.mkdirs (io/file top "share" "timezone"))
    (spit (io/file long-dir (str (apply str (repeat 5 "module-name-")) ".so")) "long contents")
    (spit (io/file bin "postgres") "#!/bin/sh\necho postgres\n")
    (Files/setPosixFilePermissions (.toPath (io/file bin "postgres")) (PosixFilePermissions/fromString "rwxr-xr-x"))
    (spit (io/file top "share" "timezone" "UCT") "TZif")
    (Files/createLink (.toPath (io/file top "share" "timezone" "UTC")) (.toPath (io/file top "share" "timezone" "UCT")))
    (Files/createLink (.toPath (io/file long-dir "hard-linked-with-a-long-name-too")) (.toPath (io/file top "share" "timezone" "UCT")))
    (Files/createSymbolicLink (.toPath (io/file top "lib" "libpq.so")) (.toPath (io/file "libpq.so.5"))
                              (make-array java.nio.file.attribute.FileAttribute 0))
    (spit (io/file top "lib" "libpq.so.5") "libpq")))

(deftest untar-unpacks-as-gnu-tar-does
  (with-scratch [dir "untar"]
    (let [src (io/file dir "src")
          top-name "postgresql-0.0.0-test-target"]
      (sample-tree! (io/file src top-name))
      (doseq [format ["gnu" "pax" "ustar"]]
        (testing format
          (let [archive (io/file dir (str format ".tar.gz"))
                {:keys [exit err]} (shell/sh "tar" (str "--format=" format) "-czf" (str archive)
                                                          "-C" (str src) top-name)]
            (if (and (= "ustar" format) (not (zero? exit)))
              (is (str/includes? err "too long") "ustar can't hold the long name, so it isn't compared")
              (let [expected (io/file dir (str format "-tar"))
                    actual (io/file dir (str format "-clj"))]
                (is (zero? exit) err)
                (.mkdirs expected) (.mkdirs actual)
                (is (zero? (:exit (shell/sh "tar" "-xzf" (str archive) "-C" (str expected) "--strip-components=1"))))
                (install/untar! (Files/readAllBytes (.toPath archive)) actual)
                (is (= (tree expected) (tree actual)))
                (is (some #(> (count %) 100) (keys (tree actual))) "a path over 100 bytes, in full")))))))))

(defn- serve-release
  "A stand-in for GitHub: theseus-rs/postgresql-binaries' release `version`
  with `archive` for this machine and a .sha256 holding `sha256`."
  [version ^bytes archive sha256 requests]
  (let [name (str "postgresql-" version "-" (install/target) ".tar.gz")
        port-promise (promise)
        server (http/run-server
                (fn [{:keys [uri]}]
                  (swap! requests conj uri)
                  (let [base (str "http://127.0.0.1:" @port-promise)]
                    (cond
                      (= uri (str "/releases/tags/" version))
                      {:status 200 :headers {"content-type" "application/json"}
                       :body (json/write-str {"tag_name" version
                                              "assets" [{"name" (str name ".manifest.json") "browser_download_url" (str base "/manifest")}
                                                        {"name" name "browser_download_url" (str base "/archive")}
                                                        {"name" (str name ".sha256") "browser_download_url" (str base "/sha256")}]})}
                      (= uri "/releases") {:status 200 :body "[]"}
                      (= uri "/archive") {:status 302 :headers {"location" (str base "/objects/archive")}}
                      (= uri "/objects/archive") {:status 200 :body (ByteArrayInputStream. archive)}
                      (= uri "/sha256") {:status 200 :body (str sha256 "  " name "\n")}
                      :else {:status 404 :body "Not Found"})))
                {:ip "127.0.0.1" :port 0 :legacy-return-value? false})]
    (deliver port-promise (http/server-port server))
    server))

(deftest a-release-is-downloaded-checked-and-unpacked-into-place
  (with-scratch [dir "install"]
    (let [src (io/file dir "src")
          _ (sample-tree! (io/file src "postgresql-0.0.1-x"))
          archive (io/file dir "a.tar.gz")
          _ (shell/sh "tar" "--format=gnu" "-czf" (str archive) "-C" (str src) "postgresql-0.0.1-x")
          bytes (Files/readAllBytes (.toPath archive))
          sha (apply str (map #(format "%02x" %) (.digest (MessageDigest/getInstance "SHA-256") bytes)))
          requests (atom [])
          with-release (fn [sha f]
                         (let [server (serve-release "0.0.1" bytes sha requests)]
                           (try (binding [install/*releases-api* (str "http://127.0.0.1:" (http/server-port server) "/releases")]
                                  (f))
                                (finally (http/server-stop! server)))))
          target (io/file dir "postgresql" "0.0.1")]
      (with-release sha #(install/install! "0.0.1" target))
      (is (= ["/releases/tags/0.0.1" "/archive" "/objects/archive" "/sha256"] @requests))
      (let [unpacked (io/file dir "expected")]
        (.mkdirs unpacked)
        (install/untar! bytes unpacked)
        (is (= (tree unpacked) (tree target))))
      (is (= ["0.0.1"] (vec (.list (io/file dir "postgresql")))) "no temporary directory or lock file left")
      (testing "an installed release isn't fetched again"
        (reset! requests [])
        (with-release sha #(install/install! "0.0.1" target))
        (is (empty? @requests)))
      (testing "an archive that doesn't match its hash is refused, and nothing installed"
        (let [other (io/file dir "postgresql" "0.0.2")
              e (try (with-release (apply str (repeat 64 "0")) #(install/install! "0.0.1" other))
                     nil
                     (catch clojure.lang.ExceptionInfo e e))]
          (is (= (str "Archive hash [" sha "] does not match expected hash [" (apply str (repeat 64 "0")) "]") (ex-message e)))
          (is (not (.exists other)))))
      (testing "a version without a release"
        (let [e (try (with-release sha #(install/install! "9.9.9" (io/file dir "postgresql" "9.9.9"))) nil
                     (catch clojure.lang.ExceptionInfo e e))]
          (is (= "version not found for '=9.9.9'" (ex-message e))))))))

(defn- put-ascii! [^bytes buf off ^String s]
  (let [bs (.getBytes s StandardCharsets/UTF_8)]
    (System/arraycopy bs 0 buf (int off) (alength bs))))

(defn- ustar-tar-gz
  "Builds a gzip-compressed ustar archive from entry maps with :name, :type,
  and optional :link, :content (bytes), and :mode."
  [entries]
  (let [raw (ByteArrayOutputStream.)]
    (doseq [{:keys [name type link content mode] :or {link "" content (byte-array 0) mode 0644}} entries]
      (let [header (byte-array 512)
            ^bytes data content
            size (alength data)
            kind-byte (cond
                        (= type \u0000) 0
                        (char? type) (int type)
                        :else (int type))]
        (put-ascii! header 0 name)
        (put-ascii! header 100 (format "%07o\u0000" mode))
        (put-ascii! header 108 "0000000\u0000")
        (put-ascii! header 116 "0000000\u0000")
        (put-ascii! header 124 (format "%011o\u0000" size))
        (put-ascii! header 136 "00000000000\u0000")
        (dotimes [i 8] (aset-byte header (+ 148 i) (byte 32)))
        (aset-byte header 156 (unchecked-byte kind-byte))
        (put-ascii! header 157 link)
        (put-ascii! header 257 "ustar\u0000")
        (put-ascii! header 263 "00")
        (let [checksum (reduce (fn [acc b] (+ acc (bit-and b 0xff))) 0 header)]
          (put-ascii! header 148 (format "%06o\u0000 " checksum)))
        (.write raw header)
        (when (pos? size)
          (.write raw data)
          (let [pad (mod (- 512 (mod size 512)) 512)]
            (when (pos? pad)
              (.write raw (byte-array pad)))))))
    (.write raw (byte-array 1024))
    (let [gz (ByteArrayOutputStream.)]
      (with-open [out (GZIPOutputStream. gz)]
        (.write out (.toByteArray raw)))
      (.toByteArray gz))))

(deftest fetch-archive-fails-closed-without-sha256
  (let [name (str "postgresql-0.0.1-" (install/target) ".tar.gz")
        requests (atom [])
        port-promise (promise)
        server (http/run-server
                (fn [{:keys [uri]}]
                  (swap! requests conj uri)
                  (let [base (str "http://127.0.0.1:" @port-promise)]
                    (cond
                      (= uri "/releases/tags/0.0.1")
                      {:status 200 :headers {"content-type" "application/json"}
                       :body (json/write-str {"tag_name" "0.0.1"
                                              "assets" [{"name" (str name ".manifest.json") "browser_download_url" (str base "/manifest")}
                                                        {"name" name "browser_download_url" (str base "/archive")}]})}
                      (= uri "/archive") {:status 302 :headers {"location" (str base "/objects/archive")}}
                      (= uri "/objects/archive") {:status 200 :body (ByteArrayInputStream. (byte-array 0))}
                      :else {:status 404 :body "Not Found"})))
                {:ip "127.0.0.1" :port 0 :legacy-return-value? false})]
    (deliver port-promise (http/server-port server))
    (try
      (binding [install/*releases-api* (str "http://127.0.0.1:" (http/server-port server) "/releases")]
        (let [e (try (install/fetch-archive "0.0.1")
                     nil
                     (catch clojure.lang.ExceptionInfo e e))]
          (is (some? e) "fetch-archive must fail closed when .sha256 asset is absent")
          (is (= (str "asset hash not found for asset '" name "'") (ex-message e)))
          (is (not-any? #{"/archive" "/objects/archive"} @requests)
              "archive must not be downloaded when .sha256 asset is missing")))
      (finally (http/server-stop! server)))))

(deftest untar-rejects-symlink-escape-and-follows-no-links
  (with-scratch [dir "untar-security"]
    (let [outside (doto (io/file dir "outside") .mkdirs)
          outside-file (io/file dir "outside-file.txt")
          outside-secret (io/file outside "secret.txt")
          root-name "extract-root"
          payload (.getBytes "evil" StandardCharsets/UTF_8)
          ok-bytes (.getBytes "ok" StandardCharsets/UTF_8)
          fresh-root! (fn [label]
                        (let [r (doto (io/file dir label root-name) .mkdirs)]
                          r))
          assert-rejected! (fn [label root entries]
                             (let [archive (ustar-tar-gz entries)
                                   e (try (install/untar! archive root)
                                          nil
                                          (catch clojure.lang.ExceptionInfo e e))]
                               (is (some? e) (str label ": expected untar! to reject archive"))
                               (is (= "original" (slurp outside-file :encoding "UTF-8"))
                                   (str label ": outside file must remain untouched"))
                               (is (= ["secret.txt"] (vec (sort (.list outside))))
                                   (str label ": no files or directories may be created outside root"))))]
      (spit outside-file "original" :encoding "UTF-8")
      (spit outside-secret "secret" :encoding "UTF-8")
      (testing "symlink targets escaping root or targeting root itself are rejected"
        (assert-rejected! "absolute symlink target"
                          (fresh-root! "abs")
                          [{:name "pkg/bin/evil" :type \2 :link (.getPath (io/file outside "pwn"))}])
        (assert-rejected! "relative escaping symlink target"
                          (fresh-root! "rel-esc")
                          [{:name "pkg/d1/evil" :type \2 :link "../../outside"}])
        (assert-rejected! "symlink traversing outside then back into root basename"
                          (fresh-root! "bounce")
                          [{:name "pkg/evil" :type \2 :link (str "../" root-name "/x")}])
        (assert-rejected! "symlink targeting extraction root itself"
                          (fresh-root! "root-target")
                          [{:name "pkg/a/evil" :type \2 :link ".."}])
        (assert-rejected! "chained symlinks escaping root (target first)"
                          (fresh-root! "chain-target-first")
                          [{:name "pkg/d1/d2/" :type \5 :mode 0755}
                           {:name "pkg/d1/d2/s1" :type \2 :link "../../x"}
                           {:name "pkg/d1/d2/s2" :type \2 :link "s1/../.."}])
        (assert-rejected! "chained symlinks escaping root (reverse order)"
                          (fresh-root! "chain-reverse")
                          [{:name "pkg/d1/d2/" :type \5 :mode 0755}
                           {:name "pkg/d1/d2/s2" :type \2 :link "s1/../.."}
                           {:name "pkg/d1/d2/s1" :type \2 :link "../../x"}]))
      (testing "entries through symlink ancestors or onto existing symlinks are rejected"
        (let [plant! (fn [label]
                       (let [r (fresh-root! label)]
                         (Files/createSymbolicLink (.toPath (io/file r "symdir")) (.toPath outside) (make-array FileAttribute 0))
                         (Files/createSymbolicLink (.toPath (io/file r "existing-link")) (.toPath outside-file) (make-array FileAttribute 0))
                         r))]
          (assert-rejected! "dir through symlink ancestor"
                            (plant! "dir-via-sym")
                            [{:name "pkg/symdir/newdir" :type \5 :mode 0755}])
          (assert-rejected! "dir onto existing symlink"
                            (plant! "dir-on-sym")
                            [{:name "pkg/existing-link" :type \5 :mode 0755}])
          (doseq [[label kind] [["reg-0" \0] ["reg-nul" \u0000] ["reg-7" \7]]]
            (assert-rejected! (str label " through symlink ancestor")
                              (plant! (str label "-via-sym"))
                              [{:name "pkg/symdir/evil.txt" :type kind :content payload}])
            (assert-rejected! (str label " onto existing symlink")
                              (plant! (str label "-on-sym"))
                              [{:name "pkg/existing-link" :type kind :content payload}]))
          (assert-rejected! "symlink through symlink ancestor"
                            (plant! "sym-via-sym")
                            [{:name "pkg/symdir/newlink" :type \2 :link "ok"}])
          (let [r (plant! "sym-on-sym")]
            (assert-rejected! "symlink onto existing symlink"
                              r
                              [{:name "pkg/existing-link" :type \2 :link "ok"}])
            (is (= (.toPath outside-file) (Files/readSymbolicLink (.toPath (io/file r "existing-link"))))))
          (assert-rejected! "hard link destination through symlink ancestor"
                            (plant! "hl-dst-via-sym")
                            [{:name "pkg/ok.txt" :type \0 :content ok-bytes}
                             {:name "pkg/symdir/hl" :type \1 :link "pkg/ok.txt"}])
          (assert-rejected! "hard link destination onto existing symlink"
                            (plant! "hl-dst-on-sym")
                            [{:name "pkg/ok.txt" :type \0 :content ok-bytes}
                             {:name "pkg/existing-link" :type \1 :link "pkg/ok.txt"}])
          (let [r (plant! "hl-src-via-sym")]
            (assert-rejected! "hard link source through symlink ancestor"
                              r
                              [{:name "pkg/hl" :type \1 :link "pkg/symdir/secret.txt"}])
            (is (not (Files/exists (.toPath (io/file r "hl")) (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])))))
          (let [r (plant! "hl-src-symlink")]
            (assert-rejected! "hard link source is a symlink"
                              r
                              [{:name "pkg/hl" :type \1 :link "pkg/existing-link"}])
            (is (not (Files/exists (.toPath (io/file r "hl")) (into-array LinkOption [LinkOption/NOFOLLOW_LINKS])))))))
      (testing "valid internal relative symlinks and hard links still unpack"
        (let [r (fresh-root! "valid")
              archive (ustar-tar-gz [{:name "pkg/lib/libpq.so.5" :type \0 :content (.getBytes "libpq" StandardCharsets/UTF_8)}
                                     {:name "pkg/lib/libpq.so" :type \2 :link "libpq.so.5"}
                                     {:name "pkg/bin/tool" :type \0 :content (.getBytes "tool" StandardCharsets/UTF_8) :mode 0755}
                                     {:name "pkg/bin/tool-link" :type \1 :link "pkg/bin/tool"}])]
          (install/untar! archive r)
          (is (= "libpq" (slurp (io/file r "lib" "libpq.so.5") :encoding "UTF-8")))
          (is (Files/isSymbolicLink (.toPath (io/file r "lib" "libpq.so"))))
          (is (= "libpq.so.5" (str (Files/readSymbolicLink (.toPath (io/file r "lib" "libpq.so"))))))
          (is (= "tool" (slurp (io/file r "bin" "tool-link") :encoding "UTF-8"))))))))

;; --- with a server ---------------------------------------------------------------------

(deftest local-mode-starts-migrates-and-persists-across-restarts
  (when-local-mode
   (with-scratch [dir "persist"]
     (let [data-dir (io/file dir "data")
           pg (local/start! (cfg data-dir "skilj_persist" false))
           url (local/database-url pg)]
       (try
         (is (str/starts-with? url "postgresql://postgres:"))
         (is (= "postgresql://postgres:***@127.0.0.1:" (re-find #"^postgresql://postgres:\*\*\*@127\.0\.0\.1:" (local/display-url pg))))
         (is (not (str/includes? (pr-str pg) (local/load-or-create-password (local/password-file data-dir)))) "printed without the password")
         (is (= "19" (str/trim (slurp (io/file data-dir "PG_VERSION")))))
         (is (= "rw-------" (mode (local/password-file data-dir))))
         (let [app (skilj/start! {:database-url url :client-id "local-test" :background? false
                                  :contexts {wallet/context-name wallet/context}})]
           (try (is (= :accepted (:outcome (skilj/submit! app "wallet" "Deposit" {:wallet_id "w1" :amount 5}))))
                (finally (skilj/stop! app))))
         (finally (local/shutdown! pg)))
       (is (not (.exists (io/file data-dir "postmaster.pid"))))
       (let [again (local/start! (cfg data-dir "skilj_persist" false))]
         (try
           (is (= (local/load-or-create-password (local/password-file data-dir))
                  (second (re-find #"postgres:([0-9a-f]{64})@" (local/database-url again)))))
           (is (= 1 (query-one (local/database-url again) "SELECT count(*) FROM bc_wallet.events")))
           (is (= "on" (query-one (local/database-url again) "SHOW fsync")))
           (is (= "127.0.0.1" (query-one (local/database-url again) "SHOW listen_addresses")))
           (finally (local/shutdown! again))))
       (testing "a second shutdown does nothing"
         (is (nil? (local/shutdown! pg))))))))

(deftest local-mode-can-delete-its-data-on-shutdown
  (when-local-mode
   (with-scratch [dir "cleanup"]
     (let [data-dir (io/file dir "data")
           pg (local/start! (cfg data-dir "skilj" true))]
       (is (answers? (local/database-url pg)))
       (local/shutdown! pg)
       (is (not (.exists data-dir)))
       (is (not (.exists (local/password-file data-dir))))
       (is (.exists (local/lock-file data-dir)) "the lock file stays")))))

(deftest a-cleanup-keeps-what-its-backend-did-not-make
  (when-local-mode
   (with-scratch [dir "keep"]
     (let [data-dir (io/file dir "data")
           sockets (io/file dir "data.sockets")
           log (io/file dir "data.log")]
       (.mkdirs sockets)
       (spit (io/file sockets "keep") "the application's")
       (spit log "the application's log")
       (local/shutdown! (local/start! (cfg data-dir "skilj" true)))
       (is (not (.exists data-dir)))
       (is (.exists (io/file sockets "keep")))
       (is (= "the application's log" (slurp log)))
       (testing "and when the JVM exits with the server up"
         (let [pg (local/start! (cfg data-dir "skilj" true))]
           (#'local/abandon! pg)
           (is (not (.exists data-dir)))
           (is (.exists (io/file sockets "keep")))
           (is (.exists log))))))))

(deftest local-mode-refuses-a-login-without-the-password
  (when-local-mode
   (with-scratch [dir "login"]
     (let [pg (local/start! (cfg (io/file dir "data") "skilj" false))
           url (local/database-url pg)]
       (try
         (is (answers? url))
         (is (not (answers? (str/replace url #":[0-9a-f]{64}@" ":wrong@"))))
         (is (not (answers? (str/replace url #":[0-9a-f]{64}@" "@"))))
         (finally (local/shutdown! pg)))))))

(deftest a-second-start-is-refused-as-in-use-and-the-first-keeps-answering
  (when-local-mode
   (with-scratch [dir "in-use"]
     (let [data-dir (io/file dir "data")
           pg (local/start! (cfg data-dir "skilj" false))]
       (try
         (doseq [[how f] [["start!" #(local/start! (cfg data-dir "skilj" false))]
                          ["start-existing!" #(local/start-existing! (cfg data-dir "skilj" false))]]]
           (let [e (try (f) nil (catch clojure.lang.ExceptionInfo e e))]
             (is (= :in-use (:skilj.local/error (ex-data e))) how)
             (is (str/includes? (ex-message e) (str "pg_ctl stop -D " data-dir)) (ex-message e))
             (is (str/includes? (ex-message e) "(the start failed with: local Postgres: Command error:") (ex-message e)))
           (is (answers? (local/database-url pg)) (str "the " how " stopped the running server")))
         (finally (local/shutdown! pg)))))))

(deftest a-failed-start-cleans-up-only-what-it-made
  (when-local-mode
   (with-scratch [dir "failed"]
     (with-open [taken (ServerSocket. 0 1 (java.net.InetAddress/getByName "127.0.0.1"))]
       (let [port (.getLocalPort taken)
             created (io/file dir "created")
             sockets (io/file dir "created.sockets")]
         (.mkdirs sockets)
         (spit (io/file sockets "keep") "the application's")
         (is (some? (kind #(local/start! (assoc (cfg created "skilj_failed" true) :port port)))))
         (is (not (.exists created)) "a directory this start created is left")
         (is (not (.exists (local/password-file created))))
         (is (.exists (io/file sockets "keep")) "a failed start removed a socket directory it didn't make")
         (let [existing (doto (io/file dir "existing") .mkdirs)]
           (is (some? (kind #(local/start! (assoc (cfg existing "skilj_failed" true) :port port)))))
           (is (.exists existing) "a directory that existed was removed")))))))

(deftest starting-the-existing-data-creates-nothing
  (when-local-mode
   (with-scratch [dir "existing"]
     (let [missing (io/file dir "missing")]
       (is (nil? (local/start-existing! (cfg missing "skilj_x" false))))
       (is (not (.exists missing)))
       (is (not (.exists (local/password-file missing))))
       (is (not (.exists (local/lock-file missing)))))
     (let [data-dir (io/file dir "data")]
       (local/shutdown! (local/start! (cfg data-dir "skilj_kept" false)))
       (let [e (try (local/start-existing! (cfg data-dir "skilj_other" false)) nil (catch clojure.lang.ExceptionInfo e e))]
         (is (= :no-database (:skilj.local/error (ex-data e))))
         (is (= "local Postgres: the data directory has no database \"skilj_other\" yet" (ex-message e))))
       (let [existing (local/start-existing! (cfg data-dir "skilj_kept" false))]
         (try
           (is (answers? (local/database-url existing)))
           (is (= ["skilj_kept"] (let [ds (db/datasource (local/database-url existing))]
                                   (try (mapv :datname (db/query ds ["SELECT datname::text FROM pg_database WHERE datname LIKE 'skilj_%'"]))
                                        (finally (db/close-datasource ds))))))
           (finally (local/shutdown! existing))))
       (testing "stopped: a start works straight away"
         (local/shutdown! (local/start! (cfg data-dir "skilj_kept" false))))
       (testing "it takes its turn like a start, and a cluster removed while it waited is no cluster"
         (let [turn (hold-turn data-dir)
               waiting (future (local/start-existing! (cfg data-dir "skilj_kept" false)))]
           (is (waiting? waiting) "start-existing! didn't wait its turn")
           (is (not (.exists (io/file data-dir "postmaster.pid"))))
           (delete-tree! data-dir)
           (release turn)
           (is (nil? @waiting))))))))

(deftest a-stale-pid-file-is-no-server
  (when-local-mode
   (with-scratch [dir "stale"]
     (let [data-dir (io/file dir "data")]
       (local/shutdown! (local/start! (cfg data-dir "skilj_stale" false)))
       (let [dead (first (remove #(.exists (io/file "/proc" (str %))) (range 4000000 4100000)))]
         (spit (io/file data-dir "postmaster.pid") (str dead "\n" data-dir "\n")))
       (let [restarted (try (local/start! (cfg data-dir "skilj_stale" false)) (catch clojure.lang.ExceptionInfo e e))]
         (if (instance? Exception restarted)
           (is (not= :in-use (:skilj.local/error (ex-data restarted))) (ex-message restarted))
           (local/shutdown! restarted)))))))

(deftest a-start-waits-for-another-start-on-the-same-data-directory
  (when-local-mode
   (with-scratch [dir "turns"]
     (let [data-dir (io/file dir "data")
           turn (hold-turn data-dir)
           start (future (local/start! (cfg data-dir "skilj_turns" true)))]
       (is (waiting? start) "the start didn't wait its turn")
       (is (not (.exists data-dir)) "the start acted before its turn")
       (is (not (.exists (local/password-file data-dir))))
       (release turn)
       (let [pg @start]
         (is (answers? (local/database-url pg)))
         (local/shutdown! pg))
       (is (not (.exists data-dir)))
       (is (.exists (local/lock-file data-dir)))))))

(deftest a-cleanup-shutdown-waits-its-turn-and-keeps-the-lock-file
  (when-local-mode
   (with-scratch [dir "shutdown-turn"]
     (let [data-dir (io/file dir "data")
           pg (local/start! (cfg data-dir "skilj_shutdown_turn" true))
           url (local/database-url pg)
           turn (hold-turn data-dir)
           shutdown (future (local/shutdown! pg))]
       (is (waiting? shutdown) "the shutdown didn't wait its turn")
       (is (.exists data-dir))
       (is (answers? url) "the server was stopped before the shutdown's turn")
       (release turn)
       (is (nil? @shutdown))
       (is (not (.exists data-dir)))
       (is (not (.exists (local/password-file data-dir))))
       (is (.exists (local/lock-file data-dir)) "the lock file was removed")))))

(deftest an-abandoned-cleanup-server-removes-its-files-only-in-its-turn
  (when-local-mode
   (with-scratch [dir "drop-turn"]
     (let [data-dir (io/file dir "data")
           pg (local/start! (cfg data-dir "skilj_drop_turn" true))
           turn (hold-turn data-dir)]
       (#'local/abandon! pg)
       (is (not (.exists (io/file data-dir "postmaster.pid"))) "not stopped")
       (is (.exists data-dir) "removed without its turn")
       (release turn)
       (#'local/abandon! (local/start! (cfg data-dir "skilj_drop_turn" true)))
       (is (not (.exists data-dir)))
       (is (not (.exists (local/password-file data-dir))))))))

(defn- server-major [url] (quot (parse-long (query-one url "SELECT current_setting('server_version_num')")) 10000))

(deftest a-new-data-directory-runs-19
  (when-local-mode
   (with-scratch [dir "new-19"]
     (let [data-dir (io/file dir "data")
           pg (local/start! (cfg data-dir "skilj_new" false))]
       (try
         (is (= "19" (str/trim (slurp (io/file data-dir "PG_VERSION")))))
         (is (= 19 (server-major (local/database-url pg))))
         (finally (local/shutdown! pg)))))))

(deftest an-existing-18-data-directory-stays-on-18
  (when-local-mode
   (if-not (.exists (install/installation-dir "18.6.0"))
     (println "PostgreSQL 18.6.0 isn't installed in ~/.theseus; skipping the 18 data directory test")
     (with-scratch [dir "kept-18"]
       (let [data-dir (io/file dir "data")
             password-file (local/password-file data-dir)
             _ (local/load-or-create-password password-file)
             bin (io/file (install/installation-dir "18.6.0") "bin")
             env (assoc (into {} (System/getenv)) "PGPASSWORD" (slurp password-file))
             sh (fn [& args] (let [{:keys [exit err]} (apply shell/sh (concat (map str args) [:env env]))] (is (zero? exit) err)))]
         ;; The cluster an earlier release made, as postgresql_embedded makes it
         ;; on 18.6.0; started on a socket in the scratch directory alone.
         (sh (io/file bin "initdb") "--auth" "password" "--pgdata" data-dir "--encoding" "UTF8"
             "--pwfile" password-file "--username" "postgres")
         (sh (io/file bin "pg_ctl") "start" "--pgdata" data-dir "--wait" "--log" (io/file data-dir "start.log")
             "-o" "-F -p 5499" "-o" "-c listen_addresses=" "-o" (str "-c unix_socket_directories=" dir))
         (sh (io/file bin "createdb") "-h" dir "-p" "5499" "-U" "postgres" "skilj_kept")
         (sh (io/file bin "pg_ctl") "stop" "--pgdata" data-dir "--wait" "--mode" "fast")
         (is (= "18" (str/trim (slurp (io/file data-dir "PG_VERSION")))))
         (let [pg (local/start! (cfg data-dir "skilj_kept" false))]
           (try (is (= 18 (server-major (local/database-url pg))))
                (finally (local/shutdown! pg))))
         (let [pg (local/start-existing! (cfg data-dir "skilj_kept" false))]
           (try (is (= 18 (server-major (local/database-url pg))))
                (finally (local/shutdown! pg))))
         (is (= "18" (str/trim (slurp (io/file data-dir "PG_VERSION"))))))))))

(deftest overlapping-starts-leave-the-winner-running
  (when-local-mode
   (with-scratch [dir "overlap"]
     (let [data-dir (io/file dir "data")
           starts [(future (local/start! (cfg data-dir "skilj_overlap" false)))
                   (future (local/start! (cfg data-dir "skilj_overlap" false)))]
           started (keep #(try @% (catch Exception _ nil)) starts)]
       (is (seq started) "neither start won")
       (doseq [pg started] (is (answers? (local/database-url pg)) "a winner stopped answering"))
       (run! local/shutdown! started)))))

(deftest the-running-servers-url-is-found-only-while-it-runs
  (when-local-mode
   (with-scratch [dir "running"]
     (let [data-dir (io/file dir "data")
           config (cfg data-dir "skilj_running" false)]
       (is (nil? (local/running-database-url config)))
       (is (not (.exists data-dir)) "it created something")
       (let [pg (local/start! config)]
         (try
           (let [url (local/running-database-url config)]
             (is (str/starts-with? url "postgres://postgres:"))
             (is (answers? url)))
           (finally (local/shutdown! pg))))
       (is (nil? (local/running-database-url config)))))))

;; --- the doctor's and the MCP server's --local -----------------------------------------

(defn- doctor-local [vars]
  (let [out (StringWriter.) err (StringWriter.)
        status (doctor/run ["--local"] {:contexts {wallet/context-name wallet/context}}
                           {:env #(get vars %) :out out :err err})]
    [status (str out err)]))

(defmacro ^:private ignoring-interrupts
  "Runs `body` with Ctrl-C ignored, so a signal a test sends itself that lands
  after doctor put back what listened before doesn't end the JVM."
  [& body]
  `(let [signal# (sun.misc.Signal. "INT")
         previous# (sun.misc.Signal/handle signal# (reify sun.misc.SignalHandler (handle [_# _#])))]
     (try ~@body
          (finally (Thread/sleep 200) (sun.misc.Signal/handle signal# previous#)))))

(defn- interrupt-self! []
  (let [pid (str (.pid (java.lang.ProcessHandle/current)))]
    (is (zero? (:exit (shell/sh "kill" "-INT" pid))))))

(defn- pg-ctl-stopping? [data-dir]
  (some (fn [^File proc]
          (try (let [args (str/split (slurp (io/file proc "cmdline")) #"\u0000")]
                 (and (some #(str/ends-with? % "pg_ctl") args) (some #{"stop"} args) (some #{(str data-dir)} args)))
               (catch Exception _ false)))
        (.listFiles (io/file "/proc"))))

(deftest doctor-local-checks-the-existing-data-and-stops-its-server
  (when-local-mode
   (with-scratch [dir "doctor"]
     (let [data-dir (io/file dir "data")
           settings {"SKILJ_LOCAL_DATA_DIR" (str data-dir) "SKILJ_LOCAL_DATABASE" "skilj_doctor_local"}
           config (cfg data-dir "skilj_doctor_local" false)
           start-and-stop! #(local/shutdown! (local/start! config))]
       (let [[status out] (doctor-local {"SKILJ_LOCAL_DATA_DIR" (str data-dir)})]
         (is (= 0 status) out)
         (is (str/includes? out (str "info[not_checked]: no local data at " data-dir " yet")) out)
         (is (not (.exists data-dir))))
       (let [pg (local/start! config)]
         (try
           (let [[status out] (doctor-local settings)]
             (is (= 1 status) out)
             (is (str/includes? out "error[local_postgres_in_use]") out)
             (is (answers? (local/database-url pg)) "doctor stopped the running server"))
           (finally (local/shutdown! pg))))
       (let [[status out] (doctor-local settings)]
         (is (= 0 status) out)
         (is (str/includes? out "database checked") out)
         (start-and-stop!))
       (testing "a cluster without the database: nothing stored, and the server stopped again"
         (let [[status out] (doctor-local (assoc settings "SKILJ_LOCAL_DATABASE" "skilj_not_there"))]
           (is (= 0 status) out)
           (is (str/includes? out "nothing stored to check") out)
           (is (not (.exists (io/file data-dir "postmaster.pid"))) out)))
       (ignoring-interrupts
       (testing "interrupted while its server starts: stopped all the same, and 130"
         (let [run (future (doctor-local settings))]
           (while (not (.exists (io/file data-dir "postmaster.pid"))) (Thread/sleep 2))
           (interrupt-self!)
           (let [[status out] @run]
             (is (= 130 status) out)
             (is (str/includes? out "interrupted; the local Postgres it started was stopped") out))
           (start-and-stop!)))
       (testing "interrupted while its server stops: it stops all the same, and 130 instead of the report"
         (let [run (future (doctor-local settings))
               deadline (+ (System/currentTimeMillis) 120000)]
           (while (and (not (pg-ctl-stopping? data-dir)) (< (System/currentTimeMillis) deadline)) (Thread/sleep 1))
           (interrupt-self!)
           (let [[status out] @run]
             (is (= 130 status) out)
             (is (str/includes? out "interrupted; the local Postgres it started was stopped") out)
             (is (not (str/includes? out "database checked")) out))
           (start-and-stop!)))
       (testing "a second interrupt while it waits for its turn gives up on the start"
         (let [turn (hold-turn data-dir)
               run (future (doctor-local settings))]
           (Thread/sleep 500)
           (interrupt-self!)
           (Thread/sleep 100)
           (interrupt-self!)
           (let [[status out] (deref run 10000 [:timeout ""])]
             (is (= 130 status) out)
             (is (str/includes? out (str "doctor: interrupted twice while local mode's Postgres was starting on " data-dir
                                         ": it may still be running"))
                 out))
           ;; The abandoned start finds no cluster once it has its turn.
           (delete-tree! data-dir)
           (release turn))))
       (let [[status out] (doctor-local (assoc settings "SKILJ_LOCAL_PORT" "not-a-port"))]
         (is (= 1 status) out)
         (is (str/includes? out "error[local_postgres_failed]: local mode's settings: local Postgres: SKILJ_LOCAL_PORT=\"not-a-port\" is not valid") out))
       (testing "--local and DATABASE_URL together are a usage error"
         (is (= 2 (first (doctor-local (assoc settings "DATABASE_URL" "postgres://x@localhost/x"))))))))))

(defn- mcp-local [vars input]
  (let [out (ByteArrayOutputStream.) err (StringWriter.)
        status (mcp/run ["--local"] {:contexts {wallet/context-name wallet/context}}
                        {:env #(get vars %) :in (ByteArrayInputStream. (.getBytes ^String input StandardCharsets/UTF_8))
                         :out out :err err})]
    [status (String. (.toByteArray out) StandardCharsets/UTF_8) (str err)]))

(deftest mcp-local-serves-the-running-server-and-refuses-when-none-runs
  (when-local-mode
   (with-scratch [dir "mcp"]
     (let [data-dir (io/file dir "data")
           vars {"SKILJ_LOCAL_DATA_DIR" (str data-dir) "SKILJ_LOCAL_DATABASE" "skilj_mcp_local"}
           call (str (json/write-str {"jsonrpc" "2.0" "id" 1 "method" "initialize" "params" {"protocolVersion" "2025-06-18"}}) "\n"
                     (json/write-str {"jsonrpc" "2.0" "id" 2 "method" "tools/call"
                                      "params" {"name" "list_bounded_contexts" "arguments" {}}}) "\n")]
       (let [[status _ err] (mcp-local vars call)]
         (is (= 2 status) err)
         (is (= (str "mcp: local mode's server isn't running on " data-dir "; start the application in local mode first"
                     " (this server starts and stops nothing)\n")
                err)))
       (is (not (.exists data-dir)) "it started something")
       (let [pg (local/start! (cfg data-dir "skilj_mcp_local" false))]
         (try
           (let [app (skilj/start! {:database-url (local/database-url pg) :client-id "local-test" :background? false
                                    :contexts {wallet/context-name wallet/context}})]
             (skilj/stop! app))
           (let [[status out err] (mcp-local vars call)]
             (is (= 0 status) err)
             (is (str/includes? out "wallet") out))
           (is (answers? (local/database-url pg)) "it stopped the running server")
           (finally (local/shutdown! pg))))
       (let [[status _ err] (mcp-local (assoc vars "SKILJ_LOCAL_PORT" "x") call)]
         (is (= 2 status))
         (is (str/starts-with? err "mcp: local mode's settings: local Postgres: SKILJ_LOCAL_PORT=\"x\" is not valid") err))
       (let [[status _ err] (mcp-local (assoc vars "DATABASE_URL" "postgres://x@localhost/x") call)]
         (is (= 2 status))
         (is (str/starts-with? err "mcp: --local serves local mode's running server; unset DATABASE_URL") err))))))
