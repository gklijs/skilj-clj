(ns interop.local-mode-root
  "Local mode's system backend, which runs when the process is root: the
  system's Postgres as the `postgres` user, for scripts/local-mode-root.sh,
  which runs it as root in a postgres:19 container. skilj-clj's own
  behaviour first, then the Rust demo server's `--local` on the same data
  directories.

    clojure -M:test -m interop.local-mode-root <work dir> <demo server binary>"
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [skilj.db :as db]
            [skilj.local :as local])
  (:import (java.nio.file Files LinkOption)
           (java.nio.file.attribute FileAttribute PosixFilePermissions)))

(def ^:private failures (atom 0))

(defn- check [ok? what & [detail]]
  (println (if ok? "ok  " "FAIL") what (if (and (not ok?) detail) (str "\n     " detail) ""))
  (when-not ok? (swap! failures inc)))

(defn- owner [f] (str (Files/getOwner (.toPath (io/file f)) (make-array LinkOption 0))))
(defn- mode [f] (PosixFilePermissions/toString (Files/getPosixFilePermissions (.toPath (io/file f)) (make-array LinkOption 0))))
(defn- q [url sql] (let [ds (db/datasource url)] (try (first (vals (first (db/query ds [sql])))) (finally (db/close-datasource ds)))))
(defn- kind [f] (try (f) nil (catch clojure.lang.ExceptionInfo e [(:skilj.local/error (ex-data e)) (ex-message e)])))

(defn- rust! [server root dir]
  (let [log (io/file root (str (.getName (io/file dir)) "-rust.log"))
        pb (doto (ProcessBuilder. ^java.util.List [server "--local"]) (.redirectErrorStream true) (.redirectOutput log))]
    (.put (.environment pb) "SKILJ_LOCAL_DATA_DIR" (str dir))
    (.put (.environment pb) "PORT" "18734")
    (.put (.environment pb) "RUST_LOG" "warn")
    (let [p (.start pb)]
      (loop [n 0]
        (cond (str/includes? (slurp log) "listening") {:process p :log log}
              (or (not (.isAlive p)) (> n 1200)) {:process p :log log :failed true}
              :else (do (Thread/sleep 100) (recur (inc n))))))))

(defn- stop-rust! [{:keys [^Process process]}] (.destroy process) (.waitFor process))

(defn -main [work server]
  (let [root (doto (io/file work) .mkdirs)
        a (io/file root "a")]
    (println "-- skilj-clj as root")
    (let [pg (local/start! {:data-dir a})
          url (local/database-url pg)]
      (check (str/starts-with? (local/display-url pg) "postgres://postgres:***@127.0.0.1:") "the system backend's URL" (local/display-url pg))
      (check (= 19 (quot (parse-long (q url "SELECT current_setting('server_version_num')")) 10000)) "the system's Postgres 19")
      (check (= "on" (q url "SHOW fsync")) "fsync on")
      (check (= "127.0.0.1" (q url "SHOW listen_addresses")) "127.0.0.1 only")
      (check (= "postgres" (owner a)) "the data directory is the postgres user's")
      (check (and (= "postgres" (owner (io/file root "a.sockets"))) (= "rwx------" (mode (io/file root "a.sockets")))) "the socket directory is the postgres user's, owner-only")
      (check (= "postgres" (owner (io/file root "a.log"))) "pg_ctl's log is the postgres user's")
      (check (and (= "root" (owner (local/password-file a))) (= "rw-------" (mode (local/password-file a)))) "the password file stays root's, owner-only")
      (check (not (.exists (io/file root "a.initpw"))) "initdb's password copy is gone")
      (let [hba (remove #(or (str/blank? %) (str/starts-with? % "#")) (str/split-lines (slurp (io/file a "pg_hba.conf"))))]
        (check (and (some #(re-find #"^local\s+all\s+all\s+peer" %) hba)
                    (some #(re-find #"^host\s+all\s+all\s+127\.0\.0\.1/32\s+scram-sha-256" %) hba)
                    (not (some #(re-find #"\btrust\b" %) hba)))
               "scram-sha-256 over TCP, peer on the socket, never trust" (str/join "\n" hba)))
      (check (some? (local/running-database-url {:data-dir a})) "running-database-url finds it")
      (let [[k m] (kind #(local/start! {:data-dir a}))]
        (check (= :in-use k) "a second start is in use" m)
        (check (str/includes? (str m) (str "stop it with `runuser -u postgres -- /usr/lib/postgresql/19/bin/pg_ctl stop -D " a "`")) "naming the stop command as the postgres user" m))
      (check (= "1" (str (q url "SELECT 1"))) "the first keeps answering")
      (local/shutdown! pg))
    (check (not (.exists (io/file a "postmaster.pid"))) "shutdown stops it")
    (let [pg (local/start-existing! {:data-dir a})]
      (check (some? pg) "start-existing! starts the existing data")
      (local/shutdown! pg))
    (let [e (kind #(local/start-existing! {:data-dir a :database "nope"}))]
      (check (= :no-database (first e)) "start-existing! without the database" e)
      (check (not (.exists (io/file a "postmaster.pid"))) "and stops the server again"))

    (let [c (io/file root "cleanup")
          pg (local/start! {:data-dir c :cleanup true})]
      (local/shutdown! pg)
      (check (every? #(not (.exists (io/file root %))) ["cleanup" "cleanup.pgpass" "cleanup.sockets" "cleanup.log"])
             "a cleanup removes the data, its password, socket directory and log" (vec (.list root)))
      (check (.exists (io/file root "cleanup.lock")) "and keeps the lock file"))

    (let [target (doto (io/file root "real") .mkdirs)
          link (io/file root "link")]
      (Files/createSymbolicLink (.toPath link) (.toPath target) (make-array FileAttribute 0))
      (check (= :symbolic-link (first (kind #(local/start! {:data-dir link})))) "a data directory that is a symbolic link is refused"))

    (let [trusted (doto (io/file root "trusted") .mkdirs)]
      (spit (io/file trusted "PG_VERSION") "19\n")
      (spit (io/file trusted "pg_hba.conf") "host all all 127.0.0.1/32 trust\n")
      (check (= :trust-authentication (first (kind #(local/start! {:data-dir trusted})))) "a data directory with trust logins is refused"))

    (println "-- the Rust demo server as root, on the same data")
    (let [rust (rust! server root a)]
      (check (not (:failed rust)) "skilj starts skilj-clj's system-backend data directory" (slurp (:log rust)))
      (let [[k m] (kind #(local/start! {:data-dir a}))]
        (check (= :in-use k) "skilj-clj's start while skilj runs it is in use" m))
      (stop-rust! rust))
    (check (not (.exists (io/file a "postmaster.pid"))) "stopping skilj's server stops its Postgres")
    (let [b (io/file root "b")
          rust (rust! server root b)]
      (check (not (:failed rust)) "skilj creates a data directory on the system backend" (slurp (:log rust)))
      (stop-rust! rust)
      (let [pg (local/start! {:data-dir b})]
        (check (= #{"admin" "banking" "courses"} (set (map :name (let [ds (db/datasource (local/database-url pg))]
                                                                   (try (db/query ds ["SELECT name FROM bounded_contexts"])
                                                                        (finally (db/close-datasource ds)))))))
               "skilj-clj starts it and reads what skilj wrote")
        (local/shutdown! pg)))

    (println (if (zero? @failures) "root: all checks passed" (str @failures " check(s) failed")))
    (shutdown-agents)
    (System/exit (if (zero? @failures) 0 1))))
