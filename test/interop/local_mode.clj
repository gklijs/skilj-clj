(ns interop.local-mode
  "Local mode across skilj and skilj-clj, for scripts/local-mode-interop.sh:
  the Rust demo server's `--local` and skilj-clj's skilj.local on the same
  data directories, each starting the cluster the other created and stopped,
  refusing to start on the one the other runs (`in use`), finding the other's
  running server for `mcp --local`, and taking turns on the same lock file.

    clojure -M:test -m interop.local-mode <demo server binary> <work dir>

  The demo's `mcp` binary is expected beside its server. Prints a line a
  check and exits 1 when one failed."
  (:require [clojure.java.io :as io]
            [clojure.java.shell :as shell]
            [clojure.string :as str]
            [interop.banking :as banking]
            [skilj.core :as skilj]
            [skilj.db :as db]
            [skilj.doctor :as doctor]
            [skilj.json :as json]
            [skilj.local :as local]
            [skilj.mcp :as mcp])
  (:import (java.io ByteArrayInputStream ByteArrayOutputStream File StringWriter)
           (java.net ServerSocket URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)
           (java.nio.charset StandardCharsets)
           (java.nio.file Files LinkOption)
           (java.nio.file.attribute PosixFilePermissions)
           (java.util.concurrent TimeUnit)))

(def ^:private failures (atom 0))

(defn- check [ok? what & [detail]]
  (println (if ok? "ok  " "FAIL") what (if (and (not ok?) detail) (str "\n     " detail) ""))
  (when-not ok? (swap! failures inc))
  ok?)

(def ^:private context {"banking" banking/context})

;; --- the Rust demo ---------------------------------------------------------------------

(defn- free-port [] (with-open [s (ServerSocket. 0)] (.getLocalPort s)))

(def ^:private started
  "The demo servers this run started, stopped when it ends however it ends."
  (let [processes (atom #{})]
    (.addShutdownHook (Runtime/getRuntime)
                      (Thread. ^Runnable (fn [] (doseq [^Process p @processes]
                                                  (.destroy p)
                                                  (.waitFor p 60 TimeUnit/SECONDS)))))
    processes))

(defn- rust-server!
  "Starts the demo server with `--local` on `data-dir`: `{:process :log :port}`,
  once it listens or has exited."
  [binary ^File data-dir]
  (let [port (free-port)
        log (File/createTempFile "skilj-local-mode-rust" ".log")
        pb (doto (ProcessBuilder. ^java.util.List [binary "--local"])
             (.redirectErrorStream true)
             (.redirectOutput log))
        env (.environment pb)]
    (.remove env "DATABASE_URL")
    (.put env "SKILJ_LOCAL_DATA_DIR" (str data-dir))
    (.put env "PORT" (str port))
    (.put env "RUST_LOG" "warn")
    (let [process (.start pb)
          _ (swap! started conj process)
          deadline (+ (System/currentTimeMillis) 120000)]
      (loop []
        (cond
          (str/includes? (slurp log) "listening") {:process process :log log :port port}
          (not (.isAlive process)) {:process process :log log :port port :exited (.exitValue process)}
          (> (System/currentTimeMillis) deadline) {:process process :log log :port port :timed-out true}
          :else (do (Thread/sleep 100) (recur)))))))

(defn- answers-http? [{:keys [port]}]
  (try
    (let [response (.send (HttpClient/newHttpClient)
                          (-> (HttpRequest/newBuilder (URI. (str "http://localhost:" port "/graphql")))
                              (.header "content-type" "application/json")
                              (.POST (HttpRequest$BodyPublishers/ofString "{\"query\":\"{__typename}\"}"))
                              (.build))
                          (HttpResponse$BodyHandlers/ofString))]
      (= 200 (.statusCode response)))
    (catch Exception _ false)))

(defn- stop-rust!
  "SIGTERM, as an operator stops it: the server drains and drops its local
  Postgres, which stops it."
  [{:keys [^Process process]}]
  (.destroy process)
  (.waitFor process 60 TimeUnit/SECONDS))

(defn- rust-mcp
  "The demo's `mcp --local` on `data-dir`, sent `lines`: what it printed."
  [binary ^File data-dir lines]
  (let [pb (doto (ProcessBuilder. ^java.util.List [(str (io/file (.getParentFile (io/file binary)) "mcp")) "--local"])
             (.redirectError java.lang.ProcessBuilder$Redirect/PIPE))
        env (.environment pb)]
    (.remove env "DATABASE_URL")
    (.put env "SKILJ_LOCAL_DATA_DIR" (str data-dir))
    (let [p (.start pb)]
      (with-open [in (.getOutputStream p)] (.write in (.getBytes (str (str/join "\n" lines) "\n") StandardCharsets/UTF_8)))
      (let [out (String. (.readAllBytes (.getInputStream p)) StandardCharsets/UTF_8)
            err (String. (.readAllBytes (.getErrorStream p)) StandardCharsets/UTF_8)]
        (.waitFor p 30 TimeUnit/SECONDS)
        {:exit (.exitValue p) :out out :err err}))))

;; --- skilj-clj -------------------------------------------------------------------------

(defn- banking-commands!
  "Deposits and withdraws on `account` through skilj-clj, as interop.banking
  does: the balance its projection answers."
  [url account]
  (let [app (skilj/start! {:database-url url :client-id "interop-local-mode" :background? false :contexts context})]
    (try
      (doseq [[cmd amount] [["DepositMoney" 100] ["WithdrawMoney" 30]]]
        (skilj/submit! app "banking" cmd {:account_id account :amount amount}))
      (:balance (:state (skilj/projection app "banking" "AccountBalance" account)))
      (finally (skilj/stop! app)))))

(defn- query [url sql]
  (let [ds (db/datasource url)]
    (try (db/query ds [sql]) (finally (db/close-datasource ds)))))

(defn- error-kind [f]
  (try (f) nil (catch clojure.lang.ExceptionInfo e [(:skilj.local/error (ex-data e)) (ex-message e)])))

(defn- clj-mcp [^File data-dir lines]
  (let [out (ByteArrayOutputStream.) err (StringWriter.)
        status (mcp/run ["--local"] {:contexts context}
                        {:env {"SKILJ_LOCAL_DATA_DIR" (str data-dir)}
                         :in (ByteArrayInputStream. (.getBytes (str (str/join "\n" lines) "\n") StandardCharsets/UTF_8))
                         :out out :err err})]
    {:exit status :out (String. (.toByteArray out) StandardCharsets/UTF_8) :err (str err)}))

(defn- clj-doctor [^File data-dir]
  (let [out (StringWriter.) err (StringWriter.)
        status (doctor/run ["--local"] {:contexts context} {:env {"SKILJ_LOCAL_DATA_DIR" (str data-dir)} :out out :err err})]
    [status (str out err)]))

(def ^:private mcp-session
  [(json/write-str {"jsonrpc" "2.0" "id" 1 "method" "initialize" "params" {"protocolVersion" "2025-06-18"}})
   "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}"
   (json/write-str {"jsonrpc" "2.0" "id" 2 "method" "tools/call" "params" {"name" "list_bounded_contexts" "arguments" {}}})])

(defn- mode [^File f]
  (PosixFilePermissions/toString (Files/getPosixFilePermissions (.toPath f) (make-array LinkOption 0))))

(defn- running? [^File data-dir] (#'local/running-postmaster? data-dir))

(defn- turn-held-elsewhere?
  "Whether another process holds the data directory's turn (`flock -n`
  fails)."
  [^File data-dir]
  (not (zero? (:exit (shell/sh "flock" "-n" (str (local/lock-file data-dir)) "true")))))

(defn- settings-lines [^File data-dir name]
  (->> (str/split-lines (slurp (io/file data-dir name)))
       (remove #(or (str/blank? %) (str/starts-with? (str/triml %) "#")))
       vec))

;; --- the checks ------------------------------------------------------------------------

(defn -main [binary work]
  (let [work (doto (.getAbsoluteFile (io/file work)) .mkdirs)
        a (io/file work "rust-created")
        b (io/file work "clojure-created")
        c (io/file work "turns")]

    (println "-- a data directory skilj created, while skilj's server runs")
    (let [rust (rust-server! binary a)]
      (try
        (check (and (not (:exited rust)) (not (:timed-out rust))) "skilj starts local mode on a new data directory" (slurp (:log rust)))
        (check (= "19" (str/trim (slurp (io/file a "PG_VERSION")))) "on PostgreSQL 19")
        (check (= "rw-------" (mode (local/password-file a))) "its password file is owner-only")
        (let [url (local/running-database-url {:data-dir a})]
          (check (some? url) "skilj-clj finds skilj's running server (running-database-url)")
          (check (= #{"admin" "banking" "courses"} (set (map :name (query url "SELECT name FROM bounded_contexts"))))
                 "and reads skilj's database through it"))
        (let [[kind message] (error-kind #(local/start! {:data-dir a}))]
          (check (= :in-use kind) "a skilj-clj start on it is refused as in use" message)
          (check (str/includes? (str message) (str "pg_ctl stop -D " a)) "naming the command that stops skilj's server" message))
        (check (= :in-use (first (error-kind #(local/start-existing! {:data-dir a})))) "so is skilj-clj's start-existing!")
        (check (answers-http? rust) "skilj's server keeps answering")
        (let [{:keys [exit out err]} (clj-mcp a mcp-session)]
          (check (and (zero? exit) (str/includes? out "\\\"banking\\\"")) "skilj-clj's mcp --local serves skilj's running server" (str out err)))
        (let [[status out] (clj-doctor a)]
          (check (and (= 1 status) (str/includes? out "error[local_postgres_in_use]")) "skilj-clj's doctor --local reports it in use" out))
        (finally (stop-rust! rust))))
    (check (not (running? a)) "stopping skilj's server stops its Postgres")

    (println "-- skilj-clj on skilj's data, stopped")
    (let [[status out] (clj-doctor a)]
      (check (and (= 0 status) (str/includes? out "database checked")) "skilj-clj's doctor --local checks skilj's data" out)
      (check (not (running? a)) "and stops the server it started"))
    (let [pg (local/start! {:data-dir a})]
      (try
        (check (= 70 (banking-commands! (local/database-url pg) "clj-on-rust")) "skilj-clj starts skilj's data directory and writes to it")
        (let [rust (rust-server! binary a)]
          (check (and (:exited rust) (not (zero? (:exited rust)))) "a skilj start on it, while skilj-clj runs it, fails")
          (check (str/includes? (slurp (:log rust)) "a server is already running on this data directory")
                 "as in use" (slurp (:log rust)))
          (check (some? (local/running-database-url {:data-dir a})) "and leaves skilj-clj's server running"))
        (let [{:keys [exit out err]} (rust-mcp binary a mcp-session)]
          (check (and (zero? exit) (str/includes? out "\\\"banking\\\"")) "skilj's mcp --local serves skilj-clj's running server" (str out err)))
        (finally (local/shutdown! pg))))
    (check (not (running? a)) "skilj-clj's shutdown stops it")
    (let [rust (rust-server! binary a)]
      (try
        (check (and (not (:exited rust)) (not (:timed-out rust)) (answers-http? rust))
               "skilj starts its data directory again, after skilj-clj wrote to it" (slurp (:log rust)))
        (finally (stop-rust! rust))))

    (println "-- a data directory skilj-clj created")
    (let [pg (local/start! {:data-dir b})]
      (try (check (= 70 (banking-commands! (local/database-url pg) "clj-created")) "skilj-clj starts local mode on a new data directory")
           (finally (local/shutdown! pg))))
    (check (= "rw-------" (mode (local/password-file b))) "its password file is owner-only")
    (doseq [conf ["pg_hba.conf" "postgresql.conf" "postgresql.auto.conf"]]
      (check (= (settings-lines a conf) (settings-lines b conf)) (str "its " conf " is the one skilj's initdb wrote")))
    (let [rust (rust-server! binary b)]
      (try
        (check (and (not (:exited rust)) (not (:timed-out rust)) (answers-http? rust))
               "skilj starts skilj-clj's data directory" (slurp (:log rust)))
        (finally (stop-rust! rust))))
    (check (not (running? b)) "and stops it again")
    (let [pg (local/start-existing! {:data-dir b})]
      (try
        (let [url (local/database-url pg)]
          (check (= 2 (count (query url "SELECT 1 FROM bc_banking.events"))) "what skilj-clj wrote is there")
          (check (seq (query url "SELECT 1 FROM roles WHERE name = 'skilj-demo admin'")) "and what skilj's server seeded"))
        (finally (local/shutdown! pg))))

    (println "-- turns")
    (let [turn (#'local/take-turn b)
          rust (future (rust-server! binary b))]
      (Thread/sleep 3000)
      (check (and (not (realized? rust)) (not (running? b))) "skilj's start waits while skilj-clj holds the turn")
      (#'local/release! turn)
      (let [rust @rust]
        (try (check (and (not (:exited rust)) (answers-http? rust)) "and starts once skilj-clj lets go" (slurp (:log rust)))
             (finally (stop-rust! rust)))))
    (let [rust (future (rust-server! binary c))
          deadline (+ (System/currentTimeMillis) 30000)]
      (while (and (not (turn-held-elsewhere? c)) (< (System/currentTimeMillis) deadline)) (Thread/sleep 5))
      (check (turn-held-elsewhere? c) "skilj holds the turn while it creates a data directory")
      (let [started (System/currentTimeMillis)
            [kind message] (error-kind #(local/start! {:data-dir c}))]
        (check (= :in-use kind) "a skilj-clj start waits for it, then finds skilj's server running" message)
        (let [rust @rust]
          (try (check (and (not (:exited rust)) (answers-http? rust)) "and skilj's start went through" (slurp (:log rust)))
               (finally (stop-rust! rust))))
        (println "     (skilj-clj waited" (- (System/currentTimeMillis) started) "ms)")))

    (println (if (zero? @failures) "local mode: skilj and skilj-clj agree" (str @failures " check(s) failed")))
    (shutdown-agents)
    (System/exit (if (zero? @failures) 0 1))))
