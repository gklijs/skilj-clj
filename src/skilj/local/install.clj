(ns skilj.local.install
  "Installing PostgreSQL for local mode as skilj's does it, through
  postgresql_embedded 0.22 and postgresql_archive 0.22: one exact release
  from theseus-rs/postgresql-binaries, built for this machine, into
  `~/.theseus/postgresql/<version>`. That is the directory skilj installs
  into too, so either runtime uses what the other installed.

  A release is found by its tag through GitHub's API (`GITHUB_TOKEN`, when
  set, is sent as a bearer token), its `postgresql-<version>-<target>.tar.gz`
  downloaded, checked against the release's `.sha256`, unpacked into a
  temporary directory beside the install and renamed into place, so a
  half-unpacked install is never taken for one.

  One difference: postgresql_archive names each file from its tar header
  alone, which cuts a path longer than 100 bytes short (the archives use GNU
  long names, for 69 of the 19.0.0 build's files). skilj-clj unpacks those
  paths in full. The server runs from either."
  (:require [clojure.java.io :as io]
            [clojure.string :as str]
            [clojure.tools.logging :as log]
            [skilj.json :as json])
  (:import (java.io BufferedInputStream ByteArrayInputStream EOFException File InputStream OutputStream)
           (java.net URI)
           (java.net.http HttpClient HttpClient$Redirect HttpRequest HttpResponse HttpResponse$BodyHandlers)
           (java.nio.charset StandardCharsets)
           (java.nio.file CopyOption FileAlreadyExistsException FileSystems Files LinkOption NoSuchFileException OpenOption Path StandardCopyOption StandardOpenOption)
           (java.nio.file.attribute BasicFileAttributes FileAttribute PosixFilePermission)
           (java.security MessageDigest SecureRandom)
           (java.time Duration Instant)
           (java.util HashSet)
           (java.util.zip GZIPInputStream)))

(defn- fail
  "An install that failed, with postgresql_archive's message: local mode
  reports it as `local Postgres: <message>`."
  ([message] (fail message nil))
  ([message cause] (throw (ex-info message {::failed true} cause))))

;; --- where -----------------------------------------------------------------------------

(defn- windows? [] (str/starts-with? (str/lower-case (System/getProperty "os.name")) "windows"))

(defn home-dir
  "Rust's `std::env::home_dir`: `HOME` (`USERPROFILE` on Windows) when set and
  not empty, else the account's home directory."
  ^File []
  (io/file (or (not-empty (System/getenv (if (windows?) "USERPROFILE" "HOME")))
               (System/getProperty "user.home")
               (System/getProperty "user.dir"))))

(defn installation-dir
  "Where `version` (exact, `19.0.0`) is installed: postgresql_embedded's
  default, `~/.theseus/postgresql/<version>`."
  ^File [version]
  (io/file (home-dir) ".theseus" "postgresql" version))

(defn- musl?
  "Whether this JVM runs on musl's C library (Alpine) rather than glibc."
  []
  (try (str/includes? (slurp "/proc/self/maps") "/ld-musl-")
       (catch Exception _ false)))

(defn target
  "The Rust target triple of this machine, which names the archive to install:
  what postgresql_archive's `target()` is for the platform skilj was built for."
  []
  (let [os (str/lower-case (System/getProperty "os.name"))
        raw-arch (System/getProperty "os.arch")
        arch (case raw-arch
               ("amd64" "x86_64") "x86_64"
               ("aarch64" "arm64") "aarch64"
               raw-arch)]
    (cond
      (str/includes? os "linux") (str arch "-unknown-linux-" (if (musl?) "musl" "gnu"))
      (or (str/includes? os "mac") (str/includes? os "darwin")) (str arch "-apple-darwin")
      (str/includes? os "windows") (str arch "-pc-windows-msvc")
      :else (str arch "-unknown-" (str/replace os #"\s+" "")))))

;; --- GitHub ----------------------------------------------------------------------------

(def ^:dynamic *releases-api*
  "theseus-rs/postgresql-binaries' releases in GitHub's API. Rebound by tests."
  "https://api.github.com/repos/theseus-rs/postgresql-binaries/releases")

(def ^:private ^SecureRandom random (SecureRandom.))

(defn- client ^HttpClient []
  (-> (HttpClient/newBuilder)
      (.followRedirects HttpClient$Redirect/NORMAL)
      (.connectTimeout (Duration/ofSeconds 30))
      (.build)))

(defn- request
  "A GET with the headers postgresql_archive sends GitHub."
  ^HttpRequest [^String url]
  (let [builder (-> (HttpRequest/newBuilder (URI. url))
                    (.timeout (Duration/ofMinutes 10))
                    (.header "X-GitHub-Api-Version" "2022-11-28")
                    (.header "User-Agent" "skilj-clj"))]
    (when-let [token (not-empty (System/getenv "GITHUB_TOKEN"))]
      (.header builder "Authorization" (str "Bearer " token)))
    (.build (.GET builder))))

(defn- transient-status? [status] (or (<= 500 status 599) (= 408 status) (= 429 status)))

(defn- send!
  "Sends `url`'s GET, retrying what reqwest_retry counts as transient - a
  failed connection, a 5xx, 408 or 429 - three times, backing off."
  ^HttpResponse [^HttpClient client url body-handler]
  (loop [attempt 0]
    (let [result (try
                   (let [^HttpResponse response (.send client (request url) body-handler)]
                     (if (and (transient-status? (.statusCode response)) (< attempt 3)) ::retry response))
                   (catch java.io.IOException e
                     (if (< attempt 3) ::retry (fail (str "error sending request for url (" url "): " (ex-message e)) e))))]
      (if (= ::retry result)
        (let [delay (bit-shift-left 1000 attempt)]
          (Thread/sleep (long (+ (/ delay 2) (.nextInt random (int (/ delay 2))))))
          (recur (inc attempt)))
        result))))

(defn- success? [^HttpResponse response] (<= 200 (.statusCode response) 299))

(defn- checked
  "reqwest's `error_for_status`."
  ^HttpResponse [^HttpResponse response url]
  (if (success? response)
    response
    (fail (str "HTTP status " (if (< (.statusCode response) 500) "client" "server") " error ("
               (.statusCode response) ") for url (" url ")"))))

(defn- tag-version
  "A release's version from its tag, `v19.0.0` read as `19.0.0`."
  [tag]
  (str/replace (str tag) #"^[^0-9]*" ""))

(defn- matches?
  "Whether a release tagged `tag` is `version` - what the version requirement
  `=<version>` matches (build metadata aside)."
  [version tag]
  (let [v (tag-version tag)]
    (or (= v version) (str/starts-with? v (str version "+")))))

(defn- release?
  [x]
  (and (map? x) (string? (get x "tag_name")) (sequential? (get x "assets"))))

(defn- release
  "The release of `version`: by its tag (bare, then with a `v`), as
  postgresql_archive asks first, else by reading every page of releases."
  [^HttpClient client version]
  (or (some (fn [tag]
              (try
                (let [^HttpResponse response (send! client (str *releases-api* "/tags/" tag) (HttpResponse$BodyHandlers/ofString))
                      body (when (success? response) (json/read-str (.body response)))]
                  (when (release? body) body))
                (catch Exception _ nil)))
            [version (str "v" version)])
      (loop [page 1]
        (let [url (str *releases-api* "?page=" page "&per_page=100")
              ^HttpResponse response (checked (send! client url (HttpResponse$BodyHandlers/ofString)) url)
              releases (json/read-str (.body response))]
          (cond
            (not (sequential? releases)) (fail (str "error decoding response body for url (" url ")"))
            (empty? releases) (fail (str "version not found for '=" version "'"))
            :else (or (first (filter #(and (release? %) (matches? version (get % "tag_name"))) releases))
                      (recur (inc page))))))))

(defn- download ^bytes [^HttpClient client url]
  (.body (checked (send! client url (HttpResponse$BodyHandlers/ofByteArray)) url)))

(defn- sha256-hex [^bytes bytes]
  (apply str (map #(format "%02x" (bit-and % 0xff)) (.digest (MessageDigest/getInstance "SHA-256") bytes))))

(defn fetch-archive
  "Downloads `version`'s archive for this machine and checks it against the
  release's `.sha256` asset: `{:version .. :name .. :bytes ..}`, or throws."
  [version]
  (let [client (client)
        found (release client version)
        version (tag-version (get found "tag_name"))
        name (str "postgresql-" version "-" (target) ".tar.gz")
        assets (get found "assets")
        asset (or (first (filter #(= name (get % "name")) assets)) (fail "asset not found"))
        hash-asset (or (first (filter #(= (str name ".sha256") (get % "name")) assets))
                       (fail (str "asset hash not found for asset '" name "'")))
        bytes (download client (get asset "browser_download_url"))
        actual (sha256-hex bytes)
        text (String. (download client (get hash-asset "browser_download_url")) StandardCharsets/UTF_8)
        expected (or (re-find #"[0-9a-f]{64}" text)
                     (fail (str "asset hash not found for asset '" name "'")))]
    (when (not= actual expected)
      (fail (str "Archive hash [" actual "] does not match expected hash [" expected "]")))
    {:version version :name name :bytes bytes}))

;; --- tar -------------------------------------------------------------------------------

(defn- read-block!
  "Fills `buf`, or answers false at the end of the stream before any byte."
  [^InputStream in ^bytes buf]
  (loop [off 0]
    (if (= off (alength buf))
      true
      (let [n (.read in buf off (- (alength buf) off))]
        (cond
          (pos? n) (recur (+ off n))
          (zero? off) false
          :else (throw (EOFException. "unexpected end of archive")))))))

(defn- read-bytes ^bytes [^InputStream in n]
  (let [buf (byte-array n)]
    (when (and (pos? n) (not (read-block! in buf)))
      (throw (EOFException. "unexpected end of archive")))
    buf))

(defn- skip! [^InputStream in n]
  (loop [left n]
    (when (pos? left)
      (let [skipped (.skip in left)]
        (if (pos? skipped)
          (recur (- left skipped))
          (if (neg? (.read in))
            (throw (EOFException. "unexpected end of archive"))
            (recur (dec left))))))))

(defn- padding [size] (mod (- 512 (mod size 512)) 512))

(defn- field-bytes
  "A header field up to its first NUL."
  ^bytes [^bytes h off len]
  (let [end (loop [i off] (if (or (= i (+ off len)) (zero? (aget h i))) i (recur (inc i))))]
    (java.util.Arrays/copyOfRange h (int off) (int end))))

(defn- field-str [^bytes h off len] (String. (field-bytes h off len) StandardCharsets/UTF_8))

(defn- number
  "A numeric header field: octal digits, or GNU's base-256 when its first
  byte has the high bit set."
  [^bytes h off len]
  (if (not (zero? (bit-and (aget h off) 0x80)))
    (reduce (fn [acc i] (+ (* acc 256) (bit-and (aget h i) 0xff)))
            (bit-and (aget h off) 0x7f) (range (inc off) (+ off len)))
    (let [digits (str/trim (str/replace (String. h (int off) (int len) StandardCharsets/US_ASCII) "\u0000" " "))]
      (if (str/blank? digits) 0 (Long/parseLong digits 8)))))

(defn- check-header! [^bytes h]
  (let [expected (number h 148 8)
        actual (reduce + (map-indexed (fn [i b] (if (<= 148 i 155) 32 (bit-and b 0xff))) h))]
    (when (not= expected actual)
      (fail "archive header checksum mismatch"))))

(defn- header-path
  "tar's own path of an entry: a ustar header's prefix and name, or the name."
  [^bytes h]
  (let [name (field-str h 0 100)]
    (if (and (= "ustar\u0000" (String. h 257 6 StandardCharsets/US_ASCII))
             (= "00" (String. h 263 2 StandardCharsets/US_ASCII)))
      (let [prefix (field-str h 345 155)]
        (if (str/blank? prefix) name (str prefix "/" name)))
      name)))

(defn- pax-records
  "A pax extended header's `length key=value` records."
  [^bytes data]
  (loop [off 0 records {}]
    (if (>= off (alength data))
      records
      (let [space (loop [i off] (if (or (= i (alength data)) (= 32 (aget data i))) i (recur (inc i))))
            length (Long/parseLong (String. data (int off) (int (- space off)) StandardCharsets/US_ASCII))
            record (String. data (int (inc space)) (int (- (+ off length) space 2)) StandardCharsets/UTF_8)
            [k v] (str/split record #"=" 2)]
        (recur (+ off length) (assoc records k v))))))

(defn- trim-nul [^bytes b]
  (let [s (String. b StandardCharsets/UTF_8)]
    (if (str/ends-with? s "\u0000") (subs s 0 (dec (count s))) s)))

(defn- components
  "A relative path's components as Rust's `Path::components` gives them: no
  empty ones, and `.` only first."
  [path]
  (let [parts (str/split path #"/")
        root? (str/starts-with? path "/")
        kept (keep-indexed (fn [i part]
                             (cond (str/blank? part) nil
                                   (and (= "." part) (pos? i)) nil
                                   :else part))
                           parts)]
    (if root? (cons "/" kept) kept)))

(defn- check-relative! [parts what]
  (when (some #{".." "/"} parts)
    (fail (str "Invalid " what " path: " (str/join "/" parts)))))

(def ^:private permissions
  [[0400 PosixFilePermission/OWNER_READ] [0200 PosixFilePermission/OWNER_WRITE] [0100 PosixFilePermission/OWNER_EXECUTE]
   [040 PosixFilePermission/GROUP_READ] [020 PosixFilePermission/GROUP_WRITE] [010 PosixFilePermission/GROUP_EXECUTE]
   [04 PosixFilePermission/OTHERS_READ] [02 PosixFilePermission/OTHERS_WRITE] [01 PosixFilePermission/OTHERS_EXECUTE]])

(defn- set-mode! [^Path path mode]
  (try
    (Files/setPosixFilePermissions path (set (keep (fn [[bit p]] (when (pos? (bit-and mode bit)) p)) permissions)))
    (catch UnsupportedOperationException _ nil)))

(def ^:private ^"[Ljava.nio.file.LinkOption;" no-follow
  (into-array LinkOption [LinkOption/NOFOLLOW_LINKS]))

(def ^:private ^"[Ljava.nio.file.OpenOption;" regular-write-options
  (into-array OpenOption [StandardOpenOption/CREATE
                          StandardOpenOption/TRUNCATE_EXISTING
                          StandardOpenOption/WRITE
                          LinkOption/NOFOLLOW_LINKS]))

(def ^:private max-symlink-hops 32)

(defn- ensure-safe-dir!
  "Ensures `dir` is `real-root` or a descendant directory within `real-root`,
  creating missing directory components without following symbolic links.
  Caches verified non-symlink directories in `verified-dirs` for this untar."
  [^Path real-root ^Path dir ^HashSet verified-dirs]
  (let [norm-root (.normalize real-root)
        norm-dir (.normalize dir)]
    (when-not (.startsWith norm-dir norm-root)
      (fail (str "Path escapes the extraction directory: " dir)))
    (when-not (or (= norm-dir norm-root) (.contains verified-dirs norm-dir))
      (let [rel (.relativize norm-root norm-dir)]
        (loop [i 0
               ^Path cur norm-root]
          (when (< i (.getNameCount rel))
            (let [^Path next-path (.normalize (.resolve cur (.getName rel i)))]
              (if (.contains verified-dirs next-path)
                (recur (inc i) next-path)
                (do
                  (when (Files/isSymbolicLink next-path)
                    (fail (str "Refusing to traverse symbolic link in extraction path: " next-path)))
                  (if (Files/exists next-path no-follow)
                    (when-not (Files/isDirectory next-path no-follow)
                      (fail (str "Extraction path component is not a directory: " next-path)))
                    (try
                      (Files/createDirectory next-path (make-array FileAttribute 0))
                      (catch FileAlreadyExistsException _
                        (when (or (Files/isSymbolicLink next-path)
                                  (not (Files/isDirectory next-path no-follow)))
                          (fail (str "Extraction path component is not a directory: " next-path))))))
                  (when-not (.startsWith (.toRealPath next-path no-follow) norm-root)
                    (fail (str "Path escapes the extraction directory: " next-path)))
                  (.add verified-dirs next-path)
                  (recur (inc i) next-path))))))))))

(defn- assert-no-symlink-ancestors!
  "Checks existing ancestor components between `real-root` and `dir` without
  following symbolic links. Returns false if any component does not exist yet;
  throws if `dir` escapes `real-root` or an existing component is a symbolic
  link or non-directory. Caches verified non-symlink directories in
  `verified-dirs` for this untar."
  [^Path real-root ^Path dir ^HashSet verified-dirs]
  (let [norm-root (.normalize real-root)
        norm-dir (.normalize dir)]
    (when-not (.startsWith norm-dir norm-root)
      (fail (str "Path escapes the extraction directory: " dir)))
    (if (or (= norm-dir norm-root) (.contains verified-dirs norm-dir))
      true
      (let [rel (.relativize norm-root norm-dir)]
        (loop [i 0
               ^Path cur norm-root]
          (if (= i (.getNameCount rel))
            true
            (let [^Path next-path (.normalize (.resolve cur (.getName rel i)))]
              (if (.contains verified-dirs next-path)
                (recur (inc i) next-path)
                (do
                  (when (Files/isSymbolicLink next-path)
                    (fail (str "Refusing to follow symbolic link in extraction path: " next-path)))
                  (if-not (Files/exists next-path no-follow)
                    false
                    (do
                      (when-not (Files/isDirectory next-path no-follow)
                        (fail (str "Extraction path component is not a directory: " next-path)))
                      (when-not (.startsWith (.toRealPath next-path no-follow) norm-root)
                        (fail (str "Path escapes the extraction directory: " next-path)))
                      (.add verified-dirs next-path)
                      (recur (inc i) next-path))))))))))))

(defn- check-symlink-target!
  "Validates a symbolic link target lexically against `real-root` before
  creating parent directories or the link. Rejects blank targets, NUL bytes,
  absolute paths, any intermediate step escaping `real-root`, `..` after an
  existing symbolic link component, and links resolving to `real-root` itself."
  [^Path real-root ^Path target ^String link]
  (when (or (str/blank? link)
            (str/includes? link "\u0000")
            (str/starts-with? link "/"))
    (fail (str "Invalid symbolic link target: " link)))
  (let [link-path (.getPath (FileSystems/getDefault) link (make-array String 0))]
    (when (.isAbsolute link-path)
      (fail (str "Invalid symbolic link target: " link)))
    (let [norm-root (.normalize real-root)
          start (.normalize (.getParent target))]
      (when-not (.startsWith start norm-root)
        (fail (str "Symbolic link escapes the extraction directory: " target)))
      (let [resolved (loop [i 0
                            ^Path cur start
                            seen-symlink? false]
                       (if (= i (.getNameCount link-path))
                         cur
                         (let [seg (str (.getName link-path i))]
                           (cond
                             (or (str/blank? seg) (= "." seg))
                             (recur (inc i) cur seen-symlink?)

                             (= ".." seg)
                             (do
                               (when seen-symlink?
                                 (fail (str "Symbolic link traverses '..' through a symbolic link: " link)))
                               (let [next-cur (.normalize (.resolve cur ".."))]
                                 (when-not (.startsWith next-cur norm-root)
                                   (fail (str "Symbolic link target escapes the extraction directory: " link)))
                                 (recur (inc i) next-cur false)))

                             :else
                             (let [next-cur (.normalize (.resolve cur seg))]
                               (when-not (.startsWith next-cur norm-root)
                                 (fail (str "Symbolic link target escapes the extraction directory: " link)))
                               (recur (inc i) next-cur (or seen-symlink? (Files/isSymbolicLink next-cur))))))))]
        (when (or (= resolved norm-root) (not (.startsWith resolved norm-root)))
          (fail (str "Symbolic link target escapes or targets the extraction directory: " link)))))))

(defn- resolve-contained-path!
  "Resolves `link-path` from `base-dir`, expanding symbolic links component by
  component with a bounded hop limit, and fails if any step escapes
  `real-root`, cycles, or exceeds `max-symlink-hops`."
  [^Path real-root ^Path base-dir ^Path link-path]
  (let [norm-root (.normalize real-root)]
    (loop [queue (vec (for [i (range (.getNameCount link-path))]
                        (str (.getName link-path i))))
           ^Path cur (.normalize base-dir)
           hops 1]
      (if (empty? queue)
        cur
        (let [seg (first queue)
              rest-q (subvec queue 1)]
          (cond
            (or (str/blank? seg) (= "." seg))
            (recur rest-q cur hops)

            (= ".." seg)
            (let [next-cur (.normalize (.resolve cur ".."))]
              (when-not (.startsWith next-cur norm-root)
                (fail (str "Symbolic link escapes the extraction directory: " next-cur)))
              (recur rest-q next-cur hops))

            :else
            (let [next-cur (.normalize (.resolve cur seg))]
              (when-not (.startsWith next-cur norm-root)
                (fail (str "Symbolic link escapes the extraction directory: " next-cur)))
              (if (Files/isSymbolicLink next-cur)
                (do
                  (when (>= hops max-symlink-hops)
                    (fail (str "Symbolic link loop or chain too deep: " next-cur)))
                  (let [next-target (Files/readSymbolicLink next-cur)
                        next-str (str next-target)]
                    (when (or (str/blank? next-str)
                              (str/includes? next-str "\u0000")
                              (.isAbsolute next-target)
                              (str/starts-with? next-str "/"))
                      (fail (str "Invalid symbolic link target: " next-str)))
                    (let [expanded (vec (concat (for [i (range (.getNameCount next-target))]
                                                  (str (.getName next-target i)))
                                                rest-q))]
                      (recur expanded (.normalize (.getParent next-cur)) (inc hops)))))
                (recur rest-q next-cur hops)))))))))

(defn- validate-symlinks!
  "Post-extraction validation over all extracted symbolic links to defeat
  out-of-order symlink chains (such as `s2 -> s1/../..` before `s1 -> ..`)."
  [^Path real-root symlinks]
  (let [norm-root (.normalize real-root)]
    (doseq [^Path symlink symlinks]
      (when-not (Files/isSymbolicLink symlink)
        (fail (str "Expected extracted symbolic link is missing or replaced: " symlink)))
      (let [link-target (Files/readSymbolicLink symlink)
            link-str (str link-target)]
        (when (or (str/blank? link-str)
                  (str/includes? link-str "\u0000")
                  (.isAbsolute link-target)
                  (str/starts-with? link-str "/"))
          (fail (str "Invalid symbolic link target: " link-str)))
        (let [resolved (resolve-contained-path! norm-root (.getParent symlink) link-target)]
          (when (or (= resolved norm-root) (not (.startsWith resolved norm-root)))
            (fail (str "Symbolic link target escapes or targets the extraction directory: " symlink))))))))

(defn- link-hard!
  "One hard link, once its target is there: answers false while it isn't.
  The target must be a regular file within the extraction directory, as
  postgresql_archive's `HardLink` requires."
  [^Path real-root ^HashSet verified-dirs {:keys [^Path destination ^Path source]}]
  (let [norm-root (.normalize real-root)
        norm-dst (.normalize destination)
        norm-src (.normalize source)]
    (when (or (= norm-dst norm-root) (not (.startsWith norm-dst norm-root)))
      (fail (str "Hard link destination escapes the extraction directory: " destination)))
    (when (or (= norm-src norm-root) (not (.startsWith norm-src norm-root)))
      (fail (str "Hard link target escapes the extraction directory: " source)))
    (if-not (and (assert-no-symlink-ancestors! norm-root (.getParent norm-src) verified-dirs)
                 (Files/exists norm-src no-follow))
      false
      (let [attributes (Files/readAttributes norm-src BasicFileAttributes no-follow)
            real-source (.toRealPath norm-src no-follow)]
        (when-not (and (.isRegularFile attributes)
                       (.startsWith real-source norm-root)
                       (not= real-source norm-root))
          (fail (str "Hard link target is not a regular file within the extraction directory: " source)))
        (ensure-safe-dir! norm-root (.getParent norm-dst) verified-dirs)
        (when (Files/isSymbolicLink norm-dst)
          (fail (str "Refusing to replace symbolic link with hard link: " norm-dst)))
        (Files/createLink norm-dst real-source)
        true))))

(defn- link-all-hard! [^Path real-root ^HashSet verified-dirs links]
  (loop [pending links]
    (when (seq pending)
      (let [unresolved (doall (remove #(link-hard! real-root verified-dirs %) pending))]
        (if (= (count unresolved) (count pending))
          (fail (str "Missing or cyclic hard link targets: " (str/join ", " (map (comp str :source) unresolved))))
          (recur unresolved))))))

(defn untar!
  "Unpacks the gzip-compressed tar `bytes` into `dir`, each path without its
  first component (the archive's top directory), as postgresql_archive's
  theseus extractor does: regular files with their mode, directories,
  symbolic links, and hard links made once what they link to is there."
  [^bytes bytes ^File dir]
  (let [root (.toPath dir)
        _ (Files/createDirectories root (make-array FileAttribute 0))
        real-root (.toRealPath root (make-array LinkOption 0))
        verified-dirs (doto (HashSet.) (.add (.normalize real-root)))
        in (BufferedInputStream. (GZIPInputStream. (ByteArrayInputStream. bytes) 65536) 65536)
        header (byte-array 512)]
    (loop [long-name nil long-link nil pax nil hard-links [] symlinks []]
      (if (or (not (read-block! in header)) (every? zero? header))
        (do
          (validate-symlinks! real-root symlinks)
          (link-all-hard! real-root verified-dirs hard-links))
        (do
          (check-header! header)
          (let [kind (char (aget header 156))
                size (if-let [s (get pax "size")] (Long/parseLong s) (number header 124 12))]
            (case kind
              \L (let [data (read-bytes in size)] (skip! in (padding size)) (recur (trim-nul data) long-link pax hard-links symlinks))
              \K (let [data (read-bytes in size)] (skip! in (padding size)) (recur long-name (trim-nul data) pax hard-links symlinks))
              \x (let [data (read-bytes in size)] (skip! in (padding size)) (recur long-name long-link (pax-records data) hard-links symlinks))
              (let [path (or long-name (get pax "path") (header-path header))
                    _ (when (str/includes? path "\u0000") (fail (str "Invalid entry path: " path)))
                    link (or long-link (get pax "linkpath") (field-str header 157 100))
                    [_prefix & stripped] (components path)
                    _ (check-relative! stripped "entry")
                    target (if (seq stripped) (.resolve real-root ^String (str/join "/" stripped)) real-root)
                    [hard-links symlinks]
                    (case kind
                      (\0 \u0000 \7)
                      (do (when-not (seq stripped)
                            (fail (str "Invalid entry path: " path)))
                          (ensure-safe-dir! real-root (.getParent target) verified-dirs)
                          (when (Files/isSymbolicLink target)
                            (fail (str "Refusing to write regular file over symbolic link: " target)))
                          (with-open [^OutputStream out (Files/newOutputStream target regular-write-options)]
                            (let [buf (byte-array 65536)]
                              (loop [left size]
                                (when (pos? left)
                                  (let [n (.read in buf 0 (int (min left (alength buf))))]
                                    (when (neg? n) (throw (EOFException. "unexpected end of archive")))
                                    (.write out buf 0 n)
                                    (recur (- left n)))))))
                          (set-mode! target (number header 100 8))
                          (skip! in (padding size))
                          [hard-links symlinks])
                      \5 (do (ensure-safe-dir! real-root target verified-dirs)
                             (skip! in (+ size (padding size)))
                             [hard-links symlinks])
                      \2 (do (when-not (seq stripped)
                               (fail (str "Invalid entry path: " path)))
                             (check-symlink-target! real-root target link)
                             (ensure-safe-dir! real-root (.getParent target) verified-dirs)
                             (when (Files/isSymbolicLink target)
                               (fail (str "Refusing to overwrite symbolic link: " target)))
                             (Files/createSymbolicLink target (.getPath (FileSystems/getDefault) link (make-array String 0))
                                                       (make-array FileAttribute 0))
                             (skip! in (+ size (padding size)))
                             [hard-links (conj symlinks target)])
                      \1 (let [_ (when-not (seq stripped)
                                   (fail (str "Invalid entry path: " path)))
                               _ (when (str/includes? link "\u0000")
                                   (fail (str "Invalid hard link path: " link)))
                               [_ & link-stripped :as link-parts] (components link)]
                           (check-relative! link-parts "hard link")
                           (when-not (seq link-stripped)
                             (fail (str "Invalid hard link path: " link)))
                           (skip! in (+ size (padding size)))
                           [(conj hard-links {:destination target
                                              :source (.resolve real-root ^String (str/join "/" link-stripped))})
                            symlinks])
                      (do (skip! in (+ size (padding size))) [hard-links symlinks]))]
                (recur nil nil nil hard-links symlinks)))))))))

;; --- installing ------------------------------------------------------------------------

(defn- acquire-lock
  "postgresql_archive's `postgresql-archive.lock` beside the install: removed
  when it is more than five minutes old, then created (or truncated). Like
  postgresql_archive's, it marks an unpacking in progress; it doesn't exclude one."
  ^File [^File parent]
  (let [lock (io/file parent "postgresql-archive.lock")]
    (when (.isFile lock)
      (let [^BasicFileAttributes attributes (Files/readAttributes (.toPath lock) BasicFileAttributes ^"[Ljava.nio.file.LinkOption;" (make-array LinkOption 0))
            created (.creationTime attributes)]
        (when (> (.getSeconds (Duration/between (.toInstant created) (Instant/now))) 300)
          (log/warn "Stale lock file detected; removing file to attempt process recovery:" (str lock))
          (Files/deleteIfExists (.toPath lock)))))
    (spit lock "")
    lock))

(defn- temp-dir-in
  "tempfile's `tempdir_in`: a new `.tmpXXXXXX` directory in `parent`."
  ^File [^File parent]
  (let [chars "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"]
    (loop []
      (let [dir (io/file parent (apply str ".tmp" (repeatedly 6 #(.charAt chars (.nextInt random (count chars))))))]
        (if (try (Files/createDirectory (.toPath dir) (make-array FileAttribute 0)) true
                 (catch FileAlreadyExistsException _ false))
          dir
          (recur))))))

(defn- delete-tree! [^File f]
  (when (and (.isDirectory f) (not (Files/isSymbolicLink (.toPath f))))
    (run! delete-tree! (.listFiles f)))
  (Files/deleteIfExists (.toPath f)))

(defn extract!
  "Unpacks `bytes` to `out-dir` as postgresql_archive does: into a temporary
  directory beside it, renamed into place, unless another process installed
  it meanwhile."
  [^bytes bytes ^File out-dir]
  (let [parent (or (.getParentFile out-dir) out-dir)]
    (.mkdirs parent)
    (let [lock (acquire-lock parent)]
      (if (.exists out-dir)
        (Files/delete (.toPath lock))
        (let [tmp (temp-dir-in parent)]
          (try
            (untar! bytes tmp)
            (catch Throwable t
              (delete-tree! tmp)
              (throw t)))
          (if (.exists out-dir)
            (delete-tree! tmp)
            (Files/move (.toPath tmp) (.toPath out-dir) (into-array CopyOption [StandardCopyOption/ATOMIC_MOVE])))
          (when (.isFile lock) (Files/delete (.toPath lock))))))))

(defn install!
  "Makes sure `version` (exact) is installed at `dir`: downloads, checks and
  unpacks it when `dir` doesn't exist yet. Throws with postgresql_archive's
  message when that fails."
  [version ^File dir]
  (when-not (.exists dir)
    (let [{:keys [bytes]} (try (fetch-archive version)
                               (catch clojure.lang.ExceptionInfo e (throw e))
                               (catch Exception e (fail (or (ex-message e) (str e)) e)))]
      (try (extract! bytes dir)
           (catch clojure.lang.ExceptionInfo e (throw e))
           (catch Exception e (fail (or (ex-message e) (str e)) e)))))
  dir)
