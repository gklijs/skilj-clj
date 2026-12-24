(ns skilj.local
  "skilj's local mode (`skilj::local`, docs/architecture.md §216 in the skilj
  repository): a real PostgreSQL server in a data directory of this
  process's own, one database in it, and its URL. It is no other storage
  engine and no in-memory shortcut: the same schema, migrations and
  behaviour as production, with the server owned by this process.

      (def pg (local/start! (local/config-from-env)))
      (skilj/start! {:database-url (local/database-url pg) ...})
      ...
      (local/shutdown! pg)

  Everything on disk is skilj's, so skilj and skilj-clj take turns on one
  data directory, and either starts the other's: the data directory (by
  default `skilj/postgresql` under the platform's per-user data directory),
  the superuser's random password in `<data_dir>.pgpass`, owner-only, the
  turn both take on `<data_dir>.lock`, and the encryption key file local
  mode keeps beside the data, `<data_dir>.keys.json` (`key-file`). The
  server listens on 127.0.0.1 only, with fsync on.

  **A start never stops a server it didn't start** (docs/architecture.md
  §259). A start that fails because a server already runs on the data
  directory - another process's, skilj's or skilj-clj's, or one a killed
  process left behind - fails with `:in-use`, naming the command that stops
  it, and leaves it running. Starts on one data directory take turns, and so
  does a `:cleanup` shutdown: each holds an exclusive lock on `lock-file`,
  the lock skilj's local mode takes (`flock`; on Linux taken by util-linux's
  `flock` command, which Java's own file locks don't stand in for there).

  **The Postgres version is pinned, per major** (§266): a data directory
  runs on the release of the major that created it, 19.0.0 for a new one
  and one created on 19, 18.6.0 for one created on 18 (§224); any other
  major is refused. Releases are installed on first use into
  `~/.theseus/postgresql/<version>`, shared with skilj (`skilj.local.install`).
  As root, local mode runs the system's Postgres as the `postgres` user
  instead, by the same keep-its-major rule.

  A failure throws an ex-info whose `::error` is the kind (`:in-use`,
  `:no-database`, `:invalid-config` and the rest of skilj's `local::Error`)
  and whose message is skilj's."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.tools.logging :as log]
            [skilj.local.install :as install]
            [skilj.tokens :as tokens])
  (:import (java.io File InputStream OutputStream)
           (java.net InetAddress InetSocketAddress ServerSocket)
           (java.nio.channels FileChannel OverlappingFileLockException)
           (java.nio.charset StandardCharsets)
           (java.nio.file FileAlreadyExistsException FileSystems Files LinkOption NoSuchFileException OpenOption Path StandardOpenOption)
           (java.nio.file.attribute FileAttribute PosixFilePermission PosixFilePermissions)
           (java.sql DriverManager)
           (java.util List Properties)
           (java.util.concurrent TimeUnit)))

;; --- errors ----------------------------------------------------------------------------

(defn- debug-str
  "A string as Rust's `{:?}` shows it."
  [s]
  (str "\""
       (apply str (map (fn [c]
                         (case c
                           \" "\\\"" \\ "\\\\" \newline "\\n" \return "\\r" \tab "\\t" \u0000 "\\0"
                           (if (Character/isISOControl (char c))
                             (format "\\u{%x}" (int c))
                             (str c))))
                       (str s)))
       "\""))

(defn- error-message [kind {:keys [message command stdout stderr path variable value fix database
                                  stop-command source data-dir found]}]
  (case kind
    :embedded (str "local Postgres: " message)
    :command (str "local Postgres: " command " failed: stdout=" stdout " stderr=" stderr)
    :io-socket (str "local Postgres: cannot bind a socket: " message)
    :io (str "local Postgres: " path ": " message)
    :invalid-config (str "local Postgres: " variable "=" (debug-str value) " is not valid")
    :no-system-postgres (str "local Postgres: running as root, which needs the system's PostgreSQL server "
                             "binaries, and none were found; install `postgresql`, or set SKILJ_LOCAL_PGBIN to "
                             "their directory")
    :missing-timezone-data (str "local Postgres: no UTC time zone at " path ": " fix)
    :invalid-database (str "local Postgres: database name " (debug-str database)
                           " must be ASCII letters, digits, '_' or '-'")
    :empty-password-file (str "local Postgres: password file " path " is empty")
    :symbolic-link (str "local Postgres: " path " is a symbolic link; running as root, local mode only uses a "
                        "real directory")
    :in-use (str "local Postgres: a server is already running on this data directory, or a killed "
                 "process left one running; stop it with `" stop-command "` (the start failed with: "
                 (ex-message source) ")")
    :no-database (str "local Postgres: the data directory has no database " (debug-str database) " yet")
    :unsupported-postgres-major (str "local Postgres: " data-dir " was created by PostgreSQL " (debug-str found)
                                     ", and local mode opens PostgreSQL 18 and 19 data directories only; move "
                                     "its data to a new data directory with a dump and restore "
                                     "(docs/postgres-compatibility.md, \"Local mode\")")
    :trust-authentication (str "local Postgres: " path " allows `trust` logins, which let any local process in "
                               "as superuser without a password; this data directory was initialized by an "
                               "earlier development build - move it aside and start again")))

(defn- error
  "skilj's `local::Error` of `kind`, as an ex-info with skilj's message."
  ([kind data] (error kind data nil))
  ([kind data cause]
   (ex-info (error-message kind data) (assoc (dissoc data :source :message) ::error kind) (or cause (:source data)))))

(defn- io-error [path ^Throwable e]
  (error :io {:path (str path) :message (or (ex-message e) (str e))} e))

(defn- local-error? [e] (some? (::error (ex-data e))))

(defn- embedded-error
  "postgresql_embedded's error, as skilj wraps it (`Error::Embedded`)."
  [message & [cause]]
  (error :embedded {:message message} cause))

;; --- paths -----------------------------------------------------------------------------

(defn- as-file ^File [x]
  (if (instance? Path x) (.toFile ^Path x) (io/file x)))

(defn- with-extension
  "Rust's `Path::with_extension`: the file name's extension (after its last
  dot, unless that dot starts the name) replaced by `ext`."
  ^File [x ext]
  (let [file (as-file x)
        name (.getName file)
        dot (.lastIndexOf name ".")
        stem (if (or (= ".." name) (<= dot 0)) name (subs name 0 dot))]
    (io/file (.getParentFile file) (str stem "." ext))))

(defn key-file
  "`<data_dir>.keys.json`: where local mode keeps the encryption master key,
  for a `skilj.encryption/key-file-provider` - beside the data it protects,
  created on first use (docs/architecture.md §230). Deleting the data
  directory without it is fine; deleting it without the data directory
  makes every sensitive field in that data unreadable."
  ^File [data-dir]
  (with-extension data-dir "keys.json"))

(defn password-file
  "`<data_dir>.pgpass`: the superuser's password, outside the data directory
  because `initdb` refuses a directory with anything in it."
  ^File [data-dir]
  (with-extension data-dir "pgpass"))

(defn lock-file
  "`<data_dir>.lock`, `.lock` appended to the data directory's whole name:
  what a start on the data directory, and a `:cleanup` shutdown, hold an
  exclusive lock on while they make, start or remove the cluster, so another
  waits for them. Never removed."
  ^File [data-dir]
  (let [path (str (as-file data-dir))
        absolute? (str/starts-with? path File/separator)
        parts (keep-indexed (fn [i part]
                              (cond (str/blank? part) nil
                                    (and (= "." part) (pos? i)) nil
                                    :else part))
                            (str/split path (re-pattern (java.util.regex.Pattern/quote File/separator))))]
    (io/file (str (when absolute? File/separator) (str/join File/separator parts) ".lock"))))

;; --- the config ------------------------------------------------------------------------

(def default-database "skilj")

(def ^:private local-user
  "The superuser `initdb` makes, and local mode logs in as."
  "postgres")

(defn default-data-dir
  "The platform's per-user data directory, `skilj/postgresql` under it:
  `%LOCALAPPDATA%`, else `$XDG_DATA_HOME`, else `~/.local/share`."
  ^File []
  (let [env #(System/getenv ^String %)]
    (cond
      (env "LOCALAPPDATA") (io/file (env "LOCALAPPDATA") "skilj" "postgresql")
      (env "XDG_DATA_HOME") (io/file (env "XDG_DATA_HOME") "skilj" "postgresql")
      (env "HOME") (io/file (env "HOME") ".local" "share" "skilj" "postgresql")
      :else (io/file ".skilj" "postgresql"))))

(defn config
  "Local mode's config, skilj's `LocalConfig`, with skilj's defaults for what
  `overrides` leaves out:

    :data-dir   where Postgres keeps its data, created when missing
                (default-data-dir)
    :port       nil or 0 asks for a free port
    :database   the database skilj uses, created when missing (\"skilj\")
    :cleanup    delete the data directory on shutdown (false)"
  ([] (config {}))
  ([overrides]
   (-> (merge {:data-dir (default-data-dir) :port nil :database default-database :cleanup false}
              (into {} (remove (comp nil? val)) overrides))
       (update :data-dir as-file))))

(defn validate!
  "Refuses a database name that can't be put in the URL and `CREATE DATABASE`
  as it is (`:invalid-database`): ASCII letters, digits, `_` and `-` only.
  Answers the config."
  [{:keys [database] :as config}]
  (when (or (not (string? database)) (str/blank? database)
            (not (re-matches #"[A-Za-z0-9_-]+" database)))
    (throw (error :invalid-database {:database (str database)})))
  config)

(defn config-from-env
  "The config from `SKILJ_LOCAL_DATA_DIR`, `SKILJ_LOCAL_PORT`,
  `SKILJ_LOCAL_DATABASE` and `SKILJ_LOCAL_CLEANUP` (`true`/`1`/`yes`/`on` or
  `false`/`0`/`no`/`off`), with the defaults for anything unset; `env` reads a
  variable (default `System/getenv`). A malformed value is refused
  (`:invalid-config`) rather than ignored, so a typo never starts a server
  somewhere unexpected."
  ([] (config-from-env #(System/getenv ^String %)))
  ([env]
   (let [invalid #(throw (error :invalid-config {:variable %1 :value %2}))
         port (when-let [v (env "SKILJ_LOCAL_PORT")]
                (let [n (when (re-matches #"\+?[0-9]+" v) (parse-long (str/replace v "+" "")))]
                  (if (and n (<= 0 n 65535)) n (invalid "SKILJ_LOCAL_PORT" v))))
         cleanup (when-let [v (env "SKILJ_LOCAL_CLEANUP")]
                   (case (str/lower-case v)
                     ("1" "true" "yes" "on") true
                     ("0" "false" "no" "off") false
                     (invalid "SKILJ_LOCAL_CLEANUP" v)))]
     (validate! (config {:data-dir (env "SKILJ_LOCAL_DATA_DIR")
                         :port port
                         :database (env "SKILJ_LOCAL_DATABASE")
                         :cleanup cleanup})))))

;; --- versions --------------------------------------------------------------------------

(defn postgres-version
  "The release a new data directory, and one created on 19, runs on: exactly
  19.0.0. One created on 18 keeps running on 18.6.0. As root, local mode runs
  the system's Postgres and this pin doesn't apply."
  []
  "19.0.0")

(defn- pinned-version
  "The exact release a data directory of `major` runs on, nil for a major
  local mode doesn't open. 18 is 18.6.0, not any 18.x: the 18.6.1 builds lose
  their UTC time zone when unpacked (theseus-rs/postgresql-embedded#263)."
  [major]
  (condp = major 18 "18.6.0" 19 (postgres-version) nil))

(defn- version-for
  "The release the data directory runs on: its `PG_VERSION`'s major's pin, or
  `postgres-version` before it has a cluster."
  [^File data-dir]
  (let [path (io/file data-dir "PG_VERSION")
        found (try (slurp path)
                   (catch java.io.FileNotFoundException e
                     (if (.exists path) (throw (io-error path e)) ::none))
                   (catch Exception e (throw (io-error path e))))]
    (if (= ::none found)
      (postgres-version)
      (let [found (str/trim found)]
        (or (some-> (when (re-matches #"\+?[0-9]+" found) (parse-long (str/replace found "+" ""))) pinned-version)
            (throw (error :unsupported-postgres-major {:data-dir (str data-dir) :found found})))))))

;; --- files -----------------------------------------------------------------------------

(defn- posix? [] (contains? (.supportedFileAttributeViews (FileSystems/getDefault)) "posix"))

(def ^:private no-follow (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))

(defn- owner-only-attributes ^"[Ljava.nio.file.attribute.FileAttribute;" [perms]
  (if (posix?)
    (into-array FileAttribute [(PosixFilePermissions/asFileAttribute (PosixFilePermissions/fromString perms))])
    (make-array FileAttribute 0)))

(defn- symlink? [^File f] (Files/isSymbolicLink (.toPath f)))

(defn- refuse-symlink! [^File path]
  (when (symlink? path)
    (throw (error :symbolic-link {:path (str path)}))))

(defn- create-dir-exclusive!
  "Creates the directory (its parents as needed), answering whether this call
  created it: false when a directory was there already, which is then not
  this start's to remove."
  [^File path]
  (try
    (when-let [parent (.getParentFile path)] (Files/createDirectories (.toPath parent) (make-array FileAttribute 0)))
    (Files/createDirectory (.toPath path) (make-array FileAttribute 0))
    true
    (catch FileAlreadyExistsException e
      (if (.isDirectory path) false (throw (io-error path e))))
    (catch Exception e (throw (io-error path e)))))

(defn- create-file-exclusive!
  "Creates the file, empty and owner-only, answering whether this call
  created it: false when anything was there already."
  [^File path]
  (try
    (Files/createFile (.toPath path) (owner-only-attributes "rw-------"))
    true
    (catch FileAlreadyExistsException _ false)
    (catch Exception e (throw (io-error path e)))))

(defn- remove-file-only!
  "Removes `path` only as a file: a directory found there is someone else's,
  and stays."
  [^File path]
  (let [p (.toPath path)]
    (if (and (Files/isDirectory p no-follow))
      nil
      (Files/deleteIfExists p))))

(defn- delete-tree! [^File f]
  (let [p (.toPath f)]
    (when (and (Files/isDirectory p no-follow))
      (run! delete-tree! (.listFiles f)))
    (Files/deleteIfExists p)))

(defn- remove-made!
  "Removes what a start made, `[:dir path]` with what is in it or
  `[:file path]` as a file only; one that is gone already is no error."
  [[kind ^File path]]
  (try
    (case kind :dir (delete-tree! path) :file (remove-file-only! path))
    (catch NoSuchFileException _ nil)
    (catch Exception e (throw (io-error path e)))))

(defn- restrict-to-owner! [^File path]
  (when (posix?)
    (let [p (.toPath path)
          perms (Files/getPosixFilePermissions p (make-array LinkOption 0))]
      (when (some #{PosixFilePermission/GROUP_READ PosixFilePermission/GROUP_WRITE PosixFilePermission/GROUP_EXECUTE
                    PosixFilePermission/OTHERS_READ PosixFilePermission/OTHERS_WRITE PosixFilePermission/OTHERS_EXECUTE}
                  perms)
        (Files/setPosixFilePermissions p (PosixFilePermissions/fromString "rw-------"))))))

(defn- write-owner-only!
  "Creates `file`, which must not exist, owner-only from the start (`0600`),
  holding `text`."
  [^File file ^String text]
  (with-open [channel (Files/newByteChannel (.toPath file)
                                            #{StandardOpenOption/WRITE StandardOpenOption/CREATE_NEW}
                                            (owner-only-attributes "rw-------"))]
    (.write channel (java.nio.ByteBuffer/wrap (.getBytes text StandardCharsets/UTF_8)))))

(defn load-or-create-password
  "The password in `path`, or, the first time, a new random one (256 bits,
  64 hex characters) written there owner-only. An existing file readable by
  anyone else is narrowed to owner-only rather than trusted as it is."
  [path]
  (let [file (as-file path)]
    (try
      (if (.exists file)
        (do (restrict-to-owner! file)
            (let [password (str/trim (slurp file :encoding "UTF-8"))]
              (when (str/blank? password)
                (throw (error :empty-password-file {:path (str file)})))
              password))
        (let [password (tokens/generate-secret)]
          (write-owner-only! file password)
          password))
      (catch clojure.lang.ExceptionInfo e (throw e))
      (catch Exception e (throw (io-error file e))))))

(defn- read-password
  "The password in `path`, which must exist: nothing is created."
  [^File path]
  (let [password (try (str/trim (slurp path :encoding "UTF-8"))
                      (catch Exception e (throw (io-error path e))))]
    (when (str/blank? password)
      (throw (error :empty-password-file {:path (str path)})))
    password))

;; --- turns -----------------------------------------------------------------------------

(def ^:private turn-poll-ms
  "How often a wait for the turn tries Java's file lock again."
  50)

(defn- on-path
  "The program `name` on the `PATH`, or nil."
  [name]
  (some (fn [dir] (let [f (io/file dir name)] (when (and (.isFile f) (.canExecute f)) f)))
        (str/split (or (System/getenv "PATH") "") (re-pattern (java.util.regex.Pattern/quote File/pathSeparator)))))

(def ^:private flock-command
  "util-linux's (or BusyBox's) `flock`, which takes the turn where skilj's
  `File::lock` (`flock(2)`) sees it. Java's file locks are `fcntl` locks, which
  on Linux don't meet `flock` locks at all; on the BSDs and macOS they do, and
  on Windows both are `LockFileEx`."
  (delay (when-not (str/starts-with? (str/lower-case (System/getProperty "os.name")) "windows")
           (on-path "flock"))))

(def ^:private warned-no-flock (atom false))

(defn- open-lock-file!
  "The data directory's `lock-file`, created the first time."
  ^File [data-dir]
  (let [path (lock-file data-dir)]
    (refuse-symlink! path)
    (try
      (when-let [parent (.getParentFile path)] (Files/createDirectories (.toPath parent) (make-array FileAttribute 0)))
      (with-open [_ (FileChannel/open (.toPath path) (into-array OpenOption [StandardOpenOption/CREATE StandardOpenOption/WRITE]))])
      path
      (catch Exception e (throw (io-error path e))))))

(def ^:private waiting
  "The `flock` children still waiting for a turn: a JVM exiting meanwhile ends
  them, or they would take the turn once it is free and only then let go."
  (delay (let [processes (atom #{})]
           (.addShutdownHook (Runtime/getRuntime)
                             (Thread. ^Runnable (fn [] (run! #(.destroy ^Process %) @processes))
                                      "skilj-local-turns"))
           processes)))

(defn- flock-turn
  "The turn, held by a `flock` child process until its input is closed: it
  echoes back what it is sent once it has the lock. Without `wait?`, nil when
  another holds the turn."
  [^File lock wait?]
  (let [command (cond-> [(str @flock-command) "-x"] (not wait?) (conj "-n") true (conj (str lock) "cat"))
        process (.start (ProcessBuilder. ^List command))
        ^OutputStream to (.getOutputStream process)
        ^InputStream from (.getInputStream process)]
    (swap! @waiting conj process)
    (try
      ;; A `flock -n` that found the turn taken may have exited already.
      (try (.write to (int 10)) (.flush to) (catch java.io.IOException _ nil))
      (loop []
        (cond
          (pos? (.available from))
          (do (.read from)
              (swap! @waiting disj process)
              {:release (fn [] (try (.close to) (catch Exception _ nil)) (.waitFor process))})

          (not (.isAlive process))
          (if (and (not wait?) (= 1 (.exitValue process)))
            nil
            (throw (io-error lock (java.io.IOException. (str "flock exited with " (.exitValue process) ": "
                                                             (str/trim (slurp (.getErrorStream process))))))))

          (Thread/interrupted)
          (do (.destroy process) (.waitFor process) (throw (InterruptedException.)))

          :else (do (Thread/sleep 5) (recur))))
      (catch Throwable t
        (when (.isAlive process) (.destroy process))
        (throw t))
      (finally
        (when-not (.isAlive process) (swap! @waiting disj process))))))

(defn- channel-turn
  "The turn, held with Java's own file lock."
  [^File lock wait?]
  (when (and (str/includes? (str/lower-case (System/getProperty "os.name")) "linux")
             (compare-and-set! warned-no-flock false true))
    (log/warn "no `flock` command on the PATH: local mode takes its turn with Java's file locks, which"
              "skilj's own local mode doesn't see on Linux"))
  (let [channel (FileChannel/open (.toPath lock) (into-array OpenOption [StandardOpenOption/CREATE StandardOpenOption/WRITE]))]
    (try
      (loop []
        (let [^java.nio.channels.FileLock held (try (.tryLock channel) (catch OverlappingFileLockException _ nil))]
          (cond
            held {:release (fn [] (.release held) (.close channel))}
            (not wait?) (do (.close channel) nil)
            :else (do (Thread/sleep (long turn-poll-ms)) (recur)))))
      (catch Throwable t (.close channel) (throw t)))))

(defn- take-turn
  "Waits for, and takes, the data directory's turn: `{:release f}`."
  [data-dir]
  (let [lock (open-lock-file! data-dir)]
    (try
      (if @flock-command (flock-turn lock true) (channel-turn lock true))
      (catch clojure.lang.ExceptionInfo e (throw e))
      (catch InterruptedException e (throw e))
      (catch Exception e (throw (io-error lock e))))))

(defn- try-take-turn
  "The turn without waiting: nil when another holds it, or the lock file can't
  be used."
  [data-dir]
  (try
    (let [lock (open-lock-file! data-dir)]
      (if @flock-command (flock-turn lock false) (channel-turn lock false)))
    (catch Exception _ nil)))

(defn- release! [turn] (when turn ((:release turn))))

;; --- processes -------------------------------------------------------------------------

(defn- running-as-root?
  "Whether this process runs as root, which Postgres refuses to."
  []
  (try
    (let [process (.start (ProcessBuilder. ^List (vector "id" "-u")))
          out (slurp (.getInputStream process))]
      (.waitFor process)
      (= "0" (str/trim out)))
    (catch Exception _ false)))

(defn- drain
  "Reads the stream to its end on a daemon thread: a promise of its text."
  [^InputStream in]
  (let [p (promise)]
    (doto (Thread. ^Runnable (fn [] (deliver p (try (slurp in :encoding "UTF-8") (catch Exception _ "")))))
      (.setDaemon true)
      (.start))
    p))

(defn- run-command
  "Runs `command`: `{:exit .. :out .. :err ..}`. Throws `:timeout` when it
  runs longer than `timeout-ms`, left running as postgresql_commands leaves it."
  [command {:keys [env timeout-ms]}]
  (let [builder (ProcessBuilder. ^List (mapv str command))]
    (doseq [[k v] env] (.put (.environment builder) k v))
    (let [process (.start builder)
          _ (.close (.getOutputStream process))
          out (drain (.getInputStream process))
          err (drain (.getErrorStream process))]
      (if (if timeout-ms (.waitFor process timeout-ms TimeUnit/MILLISECONDS) (do (.waitFor process) true))
        {:exit (.exitValue process) :out @out :err @err}
        (throw (ex-info "deadline has elapsed" {::timeout true}))))))

(def ^:private command-timeout-ms
  "postgresql_embedded's `timeout`, as local mode sets it."
  60000)

(defn- embedded-command!
  "One of postgresql_embedded's commands: its stdout and stderr, or a throw
  with its message - postgresql_commands' \"Command error\", the timeout's, or
  the failure to run it."
  [command & [opts]]
  (let [{:keys [exit out err]} (try (run-command command (merge {:timeout-ms command-timeout-ms} opts))
                                    (catch clojure.lang.ExceptionInfo e (throw (embedded-error (ex-message e) e)))
                                    (catch Exception e (throw (embedded-error (or (ex-message e) (str e)) e))))]
    (if (zero? exit)
      {:out out :err err}
      (throw (embedded-error (str "Command error: stdout=" out "; stderr=" err))))))

(defn- free-port
  "A port on 127.0.0.1 nothing listens on, for the system backend."
  []
  (try
    (with-open [socket (ServerSocket. 0 1 (InetAddress/getByName "127.0.0.1"))]
      (.getLocalPort socket))
    (catch Exception e (throw (error :io-socket {:message (or (ex-message e) (str e))} e)))))

(defn- ephemeral-port
  "The port postgresql_embedded picks for port 0: one free on every interface."
  []
  (try
    (with-open [socket (ServerSocket.)]
      (.bind socket (InetSocketAddress. "0.0.0.0" 0))
      (.getLocalPort socket))
    (catch Exception e (throw (embedded-error (or (ex-message e) (str e)) e)))))

;; --- the server's state ----------------------------------------------------------------

(defn- running-postmaster?
  "Whether a server runs on the data directory: its `postmaster.pid` names a
  process that is alive. A pid file a crash left behind, whose process is
  gone, Postgres removes itself on the next start. Where processes can't be
  looked up, an existing pid file counts."
  [^File data-dir]
  (if-let [contents (try (slurp (io/file data-dir "postmaster.pid")) (catch Exception _ nil))]
    (let [line (str/trim (or (first (str/split-lines contents)) ""))
          pid (when (re-matches #"\+?[0-9]+" line) (parse-long (str/replace line "+" "")))]
      (cond
        (or (nil? pid) (> pid 4294967295)) true
        (.isDirectory (io/file "/proc")) (.exists (io/file "/proc" (str pid)))
        :else true))
    false))

(defn- stop-command
  "The command that stops the server running on the data directory."
  [^File bin-dir ^File data-dir as-postgres-user?]
  (let [command (str (io/file bin-dir "pg_ctl") " stop -D " data-dir)]
    (if as-postgres-user? (str "runuser -u postgres -- " command) command)))

(defn- in-use-or
  "A start that failed while a server already ran on the data directory is
  `:in-use`, with the cause and the command that stops it."
  [e running-before? stop]
  (if running-before?
    (error :in-use {:stop-command stop :source e})
    e))

(def ^:private system-zoneinfo
  "Where a Postgres built `--with-system-tzdata` reads its time zones: what
  18.6.0 is built with. 19.0.0 bundles its own `share/timezone`."
  "/usr/share/zoneinfo")

(defn- missing-utc-zone
  "The UTC zone file the installed server would read, and how to provide it,
  when that file is missing: `[path fix]`, else nil. A build with its own
  `share/timezone` reads only that one; any other build reads the system's."
  [^File installation-dir system-zoneinfo]
  (let [bundled (io/file installation-dir "share" "timezone")]
    (if (.isDirectory bundled)
      (let [utc (io/file bundled "UTC")]
        (when-not (.exists utc)
          [(str utc) (str "this Postgres install lacks its own UTC time zone "
                          "(theseus-rs/postgresql-embedded#263); delete " installation-dir " to reinstall it")]))
      (let [utc (io/file system-zoneinfo "UTC")]
        (when-not (.exists utc)
          [(str utc) "install the system's time zone data, the `tzdata` package"])))))

(defn- refuse-trust-authentication!
  "A data directory an earlier development build initialized with `trust`
  lets any local process in as superuser; refused rather than kept."
  [^File data-dir]
  (let [hba (io/file data-dir "pg_hba.conf")]
    (when-let [contents (try (slurp hba) (catch Exception _ nil))]
      (when (some (fn [line] (some #{"trust"} (str/split (str/trim (first (str/split line #"#" 2))) #"\s+")))
                  (str/split-lines contents))
        (throw (error :trust-authentication {:path (str hba)}))))))

(defn- remove-local-files!
  "Removes the data directory, its password file, and what the server's start
  made beside it - nothing else that happens to sit there, and never the lock
  file. Each of `made` is tried even when one before it fails; the first
  failure is thrown. Call it only holding the data directory's turn."
  [^File data-dir made]
  (remove-made! [:dir data-dir])
  (remove-made! [:file (password-file data-dir)])
  (let [failures (keep (fn [m] (try (remove-made! m) nil (catch Exception e e))) made)]
    (when-let [e (first failures)] (throw e))))

(defn- clean-up-failed-start!
  "After a failed start with `:cleanup`, removes only what that start made: a
  data directory it created and initialized itself (`initialized?`), never
  while a server runs on it, its password file when it created that, and
  `made`. The lock file stays: another start may be waiting on it."
  [{:keys [cleanup ^File data-dir]} initialized? created-password? made]
  (when (and cleanup initialized? (not (.exists (io/file data-dir "postmaster.pid"))))
    (try (delete-tree! data-dir) (catch Exception _ nil))
    (when created-password?
      (try (Files/deleteIfExists (.toPath (password-file data-dir))) (catch Exception _ nil)))
    (doseq [m made] (try (remove-made! m) (catch Exception _ nil)))))

;; --- the embedded backend --------------------------------------------------------------

(defn- quote-identifier [s] (str "\"" (str/replace s "\"" "\"\"") "\""))

(defn- with-bootstrap-connection
  "Calls `f` with a connection to the server's `postgres` database, as
  postgresql_embedded's own pool connects."
  [port password f]
  (let [props (doto (Properties.) (.setProperty "user" local-user) (.setProperty "password" password))]
    (with-open [conn (DriverManager/getConnection (str "jdbc:postgresql://127.0.0.1:" port "/postgres") props)]
      (f conn))))

(defn- database-exists? [port password database]
  (try
    (with-bootstrap-connection port password
      (fn [^java.sql.Connection conn]
        (with-open [st (.prepareStatement conn "SELECT COUNT(*) FROM pg_database WHERE datname = ?")]
          (.setString st 1 database)
          (with-open [rs (.executeQuery st)]
            (.next rs)
            (= 1 (.getLong rs 1))))))
    (catch java.sql.SQLException e (throw (embedded-error (ex-message e) e)))))

(defn- create-database! [port password database]
  (try
    (with-bootstrap-connection port password
      (fn [^java.sql.Connection conn]
        (with-open [st (.createStatement conn)]
          (.execute st (str "CREATE DATABASE " (quote-identifier database))))))
    (catch java.sql.SQLException e (throw (embedded-error (ex-message e) e)))))

(defn- embedded-url
  "postgresql_embedded's `Settings::url`."
  [port password database]
  (str "postgresql://" local-user ":" password "@127.0.0.1:" port "/" database))

(defn- bin ^String [^File installation-dir program] (str (io/file installation-dir "bin" program)))

(defn- setup-embedded!
  "postgresql_embedded's `setup`: installs the release when it isn't yet, and
  initializes the data directory when it has no `postgresql.conf`."
  [^File installation-dir version ^File data-dir ^File password-file]
  (try (install/install! version installation-dir)
       (catch clojure.lang.ExceptionInfo e
         (throw (if (local-error? e) e (embedded-error (ex-message e) e)))))
  (when-not (.exists (io/file data-dir "postgresql.conf"))
    (embedded-command! [(bin installation-dir "initdb") "--auth" "password" "--pgdata" data-dir
                        "--encoding" "UTF8" "--pwfile" password-file "--username" local-user])))

(defn- start-embedded-server!
  "postgresql_embedded's `start`, with local mode's settings: 127.0.0.1 only,
  fsync on (its own `-F` overridden). Answers the port."
  [^File installation-dir {:keys [port ^File data-dir]}]
  (let [port (if (and port (pos? port)) port (ephemeral-port))]
    (embedded-command! [(bin installation-dir "pg_ctl") "start" "--pgdata" data-dir "--wait"
                        "--log" (io/file data-dir "start.log")
                        "-o" (str "-F -p " port) "-o" "-c listen_addresses=127.0.0.1" "-o" "-c fsync=on"]
                       {:env {"PGDATABASE" ""}})
    port))

(defn- stop-embedded-server!
  "postgresql_embedded's `stop`: a fast shutdown, waited for."
  [^File installation-dir ^File data-dir]
  (embedded-command! [(bin installation-dir "pg_ctl") "stop" "--pgdata" data-dir "--wait" "--mode" "fast"]))

(defn- drop-embedded!
  "What dropping postgresql_embedded's handle does: stops the server when its
  pid file is there."
  [^File installation-dir ^File data-dir]
  (when (.exists (io/file data-dir "postmaster.pid"))
    (try (run-command [(bin installation-dir "pg_ctl") "stop" "--pgdata" data-dir "--wait" "--mode" "fast"] {})
         (catch Exception _ nil))))

(defn- check-utc! [^File installation-dir]
  (when-let [[path fix] (missing-utc-zone installation-dir system-zoneinfo)]
    (throw (error :missing-timezone-data {:path path :fix fix}))))

;; --- the system backend (as root) ------------------------------------------------------

(defn- system-pg-bin
  "The system's Postgres server binaries: `SKILJ_LOCAL_PGBIN` (or
  `SKILJ_TEST_PGBIN`, its name before skilj 0.1.1); else, for an existing data
  directory, the `/usr/lib/postgresql/<major>/bin` of its `PG_VERSION`; else
  the newest one there; else wherever `pg_ctl` is on the `PATH`."
  [existing-major]
  (or (some-> (or (System/getenv "SKILJ_LOCAL_PGBIN") (System/getenv "SKILJ_TEST_PGBIN")) io/file)
      (when existing-major
        (let [bin (io/file (str "/usr/lib/postgresql/" existing-major "/bin"))]
          (when (.exists (io/file bin "pg_ctl")) bin)))
      (some->> (.listFiles (io/file "/usr/lib/postgresql"))
               (keep (fn [^File dir]
                       (when-let [v (when (re-matches #"\+?[0-9]+" (.getName dir)) (parse-long (str/replace (.getName dir) "+" "")))]
                         (let [bin (io/file dir "bin")]
                           (when (.exists (io/file bin "pg_ctl")) [v bin])))))
               seq
               (apply max-key first)
               second)
      (try
        (let [{:keys [out]} (run-command ["sh" "-c" "command -v pg_ctl"] {})
              path (str/trim out)]
          (when-not (str/blank? path) (.getParentFile (io/file path))))
        (catch Exception _ nil))))

(defn- run-as-postgres!
  "Runs a system command: its output, or `:command` when it fails."
  [command]
  (let [{:keys [exit out err]} (try (run-command command {})
                                    (catch Exception e (throw (io-error "runuser -u postgres" e))))]
    (if (zero? exit)
      out
      (throw (error :command {:command "runuser -u postgres" :stdout out :stderr err})))))

(defn- as-postgres [^File bin-dir program & args]
  (into ["runuser" "-u" "postgres" "--" (str (io/file bin-dir program))] (map str) args))

(defn- chown-to-postgres! [^File path]
  ;; `-h`: change a symlink itself, never what it points at.
  (run-as-postgres! ["chown" "-h" "postgres:postgres" (str path)]))

(defn- set-owner-only-dir! [^File path]
  (when (posix?)
    (try (Files/setPosixFilePermissions (.toPath path) (PosixFilePermissions/fromString "rwx------"))
         (catch Exception e (throw (io-error path e))))))

(defn- start-system-server!
  "`pg_ctl start` on the data directory as the `postgres` user; answers the
  port. No `-F`: the data directory is kept, so fsync stays on."
  [{:keys [port ^File data-dir]} ^File bin-dir ^File socket-dir]
  (let [port (if (and port (pos? port)) port (free-port))]
    (run-as-postgres! (as-postgres bin-dir "pg_ctl" "start" "-w" "-t" "60" "-D" data-dir
                                   "-l" (with-extension data-dir "log")
                                   "-o" (str "-p " port " -k " socket-dir " -c listen_addresses=127.0.0.1")))
    port))

(defn- system-database-exists? [{:keys [database]} ^File bin-dir ^File socket-dir port]
  (= "1" (str/trim (run-as-postgres! (as-postgres bin-dir "psql" "-h" socket-dir "-p" port "-U" local-user
                                                  "-d" "postgres" "-tAc"
                                                  (str "SELECT 1 FROM pg_database WHERE datname='" database "'"))))))

(defn- stop-system-server!
  "Stops the system server this process started, after a later step failed;
  its own failure is logged, since the step's is what the caller reports."
  [^File bin-dir ^File data-dir]
  (try (run-as-postgres! (as-postgres bin-dir "pg_ctl" "stop" "-m" "fast" "-w" "-D" data-dir))
       (catch Exception e
         (log/warn "could not stop the local Postgres again:" (ex-message e) "data dir" (str data-dir)))))

(defn- existing-major [^File data-dir]
  (let [v (try (str/trim (slurp (io/file data-dir "PG_VERSION"))) (catch Exception _ nil))]
    (when (and v (re-matches #"\+?[0-9]+" v)) (parse-long (str/replace v "+" "")))))

(defn- system-url [port password database]
  (str "postgres://" local-user ":" password "@127.0.0.1:" port "/" database))

;; --- the handle ------------------------------------------------------------------------

(deftype LocalPostgres [backend ^String database-url ^String display-url ^File data-dir cleanup made state]
  java.io.Closeable
  (close [this] ((resolve 'skilj.local/shutdown!) this)))

(defmethod print-method LocalPostgres [^LocalPostgres pg ^java.io.Writer w]
  (.write w (str "#<LocalPostgres " (.-display-url pg) ">")))

(defn database-url
  "The connection URL, **including the superuser password**: hand it to
  `skilj.core/start!`, never print or log it - `display-url` is for that."
  [^LocalPostgres pg]
  (.-database-url pg))

(defn display-url
  "`database-url` with the password replaced by `***`, safe to print."
  [^LocalPostgres pg]
  (.-display-url pg))

(defn data-dir
  "Where this server keeps its data."
  ^File [^LocalPostgres pg]
  (.-data-dir pg))

(defn- take-server!
  "The running server's backend, taken out of `pg` once: nil after that."
  [^LocalPostgres pg]
  (let [state (.-state pg)]
    (loop []
      (let [current @state]
        (cond
          (nil? (:server current)) nil
          (compare-and-set! state current (assoc current :server nil))
          (do (when-let [^Thread hook (:hook current)]
                (when-not (= hook (Thread/currentThread))
                  (try (.removeShutdownHook (Runtime/getRuntime) hook) (catch IllegalStateException _ nil))))
              (:server current))
          :else (recur))))))

(defn- abandon!
  "What dropping skilj's `LocalPostgres` without `shutdown` does, run when the
  JVM exits with the server still up: the embedded server is stopped, and with
  `:cleanup` its files removed only when the data directory's turn is free at
  once (an exit can't wait for it). The system backend's server keeps running."
  [^LocalPostgres pg]
  (when-let [server (take-server! pg)]
    (when (= :embedded (:backend server))
      (let [cleanup (.-cleanup pg)
            turn (when cleanup (try-take-turn (.-data-dir pg)))]
        (try
          (drop-embedded! (:installation-dir server) (.-data-dir pg))
          (when cleanup
            (if turn
              (try (remove-local-files! (.-data-dir pg) (.-made pg)) (catch Exception _ nil))
              (log/warn "local Postgres dropped while another start or shutdown held its data directory's"
                        "turn: its files are kept, data dir" (str (.-data-dir pg)))))
          (finally (release! turn)))))))

(defn- handle
  "A started server's handle. An embedded server still up when the JVM exits
  is stopped then, as dropping skilj's handle stops it."
  [{:keys [backend database-url password data-dir cleanup made] :as server}]
  (let [state (atom {:server (select-keys server [:backend :installation-dir :bin-dir])})
        pg (LocalPostgres. backend database-url (str/replace database-url password "***") data-dir
                           (boolean cleanup) (vec made) state)]
    (when (= :embedded backend)
      (let [hook (Thread. ^Runnable (fn [] (abandon! pg)) "skilj-local-postgres")]
        (swap! state assoc :hook hook)
        (.addShutdownHook (Runtime/getRuntime) hook)))
    pg))

;; --- starting --------------------------------------------------------------------------

(defn- start-embedded! [{:keys [^File data-dir database] :as config}]
  (let [created-dir? (create-dir-exclusive! data-dir)
        version (version-for data-dir)
        installation-dir (install/installation-dir version)
        password-file (password-file data-dir)
        created-password? (not (.exists password-file))
        password (load-or-create-password password-file)
        running-before? (running-postmaster? data-dir)
        initialized-before? (.exists (io/file data-dir "postgresql.conf"))
        initdb-ran? (volatile! false)
        port (try
               (setup-embedded! installation-dir version data-dir password-file)
               (vreset! initdb-ran? (not initialized-before?))
               (check-utc! installation-dir)
               (start-embedded-server! installation-dir config)
               (catch Exception e
                 (clean-up-failed-start! config (and created-dir? @initdb-ran?) created-password? [])
                 (throw (in-use-or e running-before? (stop-command (io/file installation-dir "bin") data-dir false)))))]
    (try
      (when-not (database-exists? port password database)
        (create-database! port password database))
      (catch Exception e
        ;; Started by this attempt: stopped again, and with :cleanup deleted.
        (drop-embedded! installation-dir data-dir)
        (when (:cleanup config)
          (try (remove-local-files! data-dir []) (catch Exception _ nil)))
        (throw e)))
    (handle {:backend :embedded :installation-dir installation-dir :password password
             :database-url (embedded-url port password database)
             :data-dir data-dir :cleanup (:cleanup config) :made []})))

(defn- start-system!
  "As root: the system's server binaries as the `postgres` user, `initdb`
  with `scram-sha-256` over TCP and `peer` on a Unix socket in
  `<data_dir>.sockets` (owner-only, the `postgres` user's), never `trust`."
  [{:keys [^File data-dir database cleanup] :as config}]
  (let [existing (existing-major data-dir)
        bin-dir (or (system-pg-bin existing) (throw (error :no-system-postgres {})))
        socket-dir (with-extension data-dir "sockets")
        _ (refuse-symlink! data-dir)
        _ (refuse-symlink! socket-dir)
        running-before? (running-postmaster? data-dir)
        created-dir? (create-dir-exclusive! data-dir)
        _ (chown-to-postgres! data-dir)
        made (cond-> [] (create-dir-exclusive! socket-dir) (conj [:dir socket-dir]))
        _ (set-owner-only-dir! socket-dir)
        _ (chown-to-postgres! socket-dir)
        password-file (password-file data-dir)
        created-password? (not (.exists password-file))
        password (load-or-create-password password-file)]
    (if (nil? existing)
      ;; initdb reads the password from a file it can open as `postgres`; the
      ;; .pgpass file stays root's, so this is a short-lived owner-only copy.
      (let [pwfile (with-extension data-dir "initpw")]
        (Files/deleteIfExists (.toPath pwfile))
        (try
          (write-owner-only! pwfile password)
          (catch Exception e (throw (io-error pwfile e))))
        (try
          (chown-to-postgres! pwfile)
          (run-as-postgres! (as-postgres bin-dir "initdb" "--auth-host=scram-sha-256" "--auth-local=peer"
                                         "-U" local-user (str "--pwfile=" pwfile) "-D" data-dir))
          (finally (try (Files/deleteIfExists (.toPath pwfile)) (catch Exception _ nil)))))
      (refuse-trust-authentication! data-dir))
    (let [log (with-extension data-dir "log")
          made (if (create-file-exclusive! log)
                 (do (chown-to-postgres! log) (conj made [:file log]))
                 made)
          port (try (start-system-server! config bin-dir socket-dir)
                    (catch Exception e
                      (clean-up-failed-start! config (and created-dir? (nil? existing)) created-password? made)
                      (throw (in-use-or e running-before? (stop-command bin-dir data-dir true)))))]
      (try
        (when-not (system-database-exists? config bin-dir socket-dir port)
          (run-as-postgres! (as-postgres bin-dir "createdb" "-h" socket-dir "-p" port "-U" local-user database)))
        (catch Exception e
          (stop-system-server! bin-dir data-dir)
          (throw e)))
      (handle {:backend :system :bin-dir bin-dir :password password
               :database-url (system-url port password database)
               :data-dir data-dir :cleanup cleanup :made made}))))

(defn start!
  "skilj's `LocalPostgres::start`: installs Postgres (first use only),
  initializes the data directory, starts the server, and creates the
  database when it doesn't exist yet. Answers the running server's handle -
  keep it for as long as what was started against its URL is in use, and stop
  it with `shutdown!` (or `.close`, so `with-open` works). Throws `:in-use`
  when a server already runs on the data directory, which it leaves alone.
  `config` is filled in with `config`'s defaults."
  [config-map]
  (let [config (validate! (config config-map))
        turn (take-turn (:data-dir config))]
    (try
      (if (running-as-root?) (start-system! config) (start-embedded! config))
      (finally (release! turn)))))

(defn- start-existing-system [{:keys [^File data-dir database] :as config} password running-before?]
  (let [bin-dir (or (system-pg-bin (existing-major data-dir)) (throw (error :no-system-postgres {})))
        socket-dir (with-extension data-dir "sockets")]
    (refuse-symlink! data-dir)
    (refuse-symlink! socket-dir)
    (refuse-trust-authentication! data-dir)
    (when-not (.exists socket-dir)
      (try (Files/createDirectories (.toPath socket-dir) (make-array FileAttribute 0))
           (catch Exception e (throw (io-error socket-dir e))))
      (set-owner-only-dir! socket-dir)
      (chown-to-postgres! socket-dir))
    (let [port (try (start-system-server! config bin-dir socket-dir)
                    (catch Exception e (throw (in-use-or e running-before? (stop-command bin-dir data-dir true)))))
          exists? (try (system-database-exists? config bin-dir socket-dir port)
                       (catch Exception e (stop-system-server! bin-dir data-dir) (throw e)))]
      (when-not exists?
        (stop-system-server! bin-dir data-dir)
        (throw (error :no-database {:database database})))
      (handle {:backend :system :bin-dir bin-dir :password password
               :database-url (system-url port password database)
               :data-dir data-dir :cleanup false :made []}))))

(defn start-existing!
  "skilj's `LocalPostgres::start_existing`: starts the server on the config's
  existing data, creating nothing - no data directory, password file, cluster
  or database - and never cleaning up: what a read-only check such as the
  doctor's `--local` needs. nil when the data directory holds no cluster (no
  `PG_VERSION`); throws `:no-database`, the server it started stopped again,
  when the cluster lacks the database, and `:in-use` when a server already
  runs on it. Takes its turn like a start. Stop it with `shutdown!`."
  [config-map]
  (let [{:keys [^File data-dir database] :as config} (validate! (config config-map))
        cluster? #(.exists (io/file data-dir "PG_VERSION"))]
    (when (cluster?)
      (let [turn (take-turn data-dir)]
        (try
          ;; Removed while it waited, by a :cleanup shutdown.
          (when (cluster?)
            (let [running-before? (running-postmaster? data-dir)
                  password (read-password (password-file data-dir))]
              (if (running-as-root?)
                (start-existing-system config password running-before?)
                (let [version (version-for data-dir)
                      installation-dir (install/installation-dir version)
                      port (try
                             (setup-embedded! installation-dir version data-dir (password-file data-dir))
                             (check-utc! installation-dir)
                             (start-embedded-server! installation-dir config)
                             (catch Exception e
                               (throw (in-use-or e running-before? (stop-command (io/file installation-dir "bin") data-dir false)))))
                      exists? (try (database-exists? port password database)
                                   (catch Exception e (drop-embedded! installation-dir data-dir) (throw e)))]
                  (when-not exists?
                    (drop-embedded! installation-dir data-dir)
                    (throw (error :no-database {:database database})))
                  (handle {:backend :embedded :installation-dir installation-dir :password password
                           :database-url (embedded-url port password database)
                           :data-dir data-dir :cleanup false :made []})))))
          (finally (release! turn)))))))

(defn shutdown!
  "Stops the server, and removes the data directory and its password file when
  `:cleanup` was asked for - and on the system backend `<data_dir>.sockets`
  and `<data_dir>.log`, each only when this server's start created it. A
  `:cleanup` shutdown takes the data directory's turn before it stops the
  server and holds it until the files are removed, so no start acts on the
  cluster in between; when the turn can't be taken, the server is stopped all
  the same and its files kept. A second call does nothing."
  [^LocalPostgres pg]
  (when-let [server (take-server! pg)]
    (let [data-dir (.-data-dir pg)
          turn (when (.-cleanup pg)
                 (try {:turn (take-turn data-dir)} (catch Exception e {:error e})))]
      (try
        (case (:backend server)
          :embedded (try (stop-embedded-server! (:installation-dir server) data-dir)
                         (catch Exception e
                           (drop-embedded! (:installation-dir server) data-dir)
                           (throw e)))
          ;; `fast`, not `immediate`: a clean shutdown, so the next start needs
          ;; no crash recovery.
          :system (run-as-postgres! (as-postgres (:bin-dir server) "pg_ctl" "stop" "-m" "fast" "-w" "-D" data-dir)))
        (when turn
          (when-let [e (:error turn)] (throw e))
          (remove-local-files! data-dir (.-made pg)))
        nil
        (finally (release! (:turn turn)))))))

(defn running-database-url
  "The URL of the server local mode already runs on the config's data
  directory, skilj's or skilj-clj's, for the MCP server's `--local`
  (docs/architecture.md §262): the port from its `postmaster.pid` once that
  says `ready`, the password from `password-file`, which must exist. nil when
  no server runs there, or one is still starting or stopping. Starts, stops
  and creates nothing. The URL holds the superuser password: pass it on,
  never print it."
  [config-map]
  (let [{:keys [^File data-dir database]} (validate! (config config-map))]
    (when (running-postmaster? data-dir)
      (when-let [contents (try (slurp (io/file data-dir "postmaster.pid")) (catch Exception _ nil))]
        (let [lines (mapv str/trim (str/split-lines contents))
              port (some-> (get lines 3) (#(when (re-matches #"\+?[0-9]+" %) (parse-long (str/replace % "+" "")))))]
          (when (and port (<= port 65535) (= "ready" (get lines 7)))
            (let [password (read-password (password-file data-dir))
                  encoded (apply str (map (fn [b]
                                            (let [c (char (bit-and b 0xff))]
                                              (if (re-matches #"[A-Za-z0-9._~-]" (str c))
                                                (str c)
                                                (format "%%%02X" (bit-and b 0xff)))))
                                          (.getBytes ^String password StandardCharsets/UTF_8)))]
              (str "postgres://" local-user ":" encoded "@127.0.0.1:" port "/" database))))))))
