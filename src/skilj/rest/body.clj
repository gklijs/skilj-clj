(ns skilj.rest.body
  "Reading a REST request body the way skilj-rest's `Json` extractor does
  (serde_json under serde_path_to_error), so a malformed body is refused with
  the same plain-text message: serde_json's wording for a syntax error, and
  for a body that doesn't fit the request type the path of the field, what
  is wrong with it, and the line and column where serde noticed.

  `parse` reads JSON keeping, for every value, where it ends; `decode`
  checks a parsed body against a request shape."
  (:require [clojure.string :as str]
            [skilj.json :as json]
            [skilj.timestamp :as ts])
  (:import (java.io ByteArrayOutputStream InputStream)
           (java.nio.charset StandardCharsets)))

;; --- reading -------------------------------------------------------------------

(defn utf8-exceeds?
  "Returns true when the UTF-8 encoding of `s` is strictly longer than
  `max-bytes`, using character-count bounds to avoid encoding when possible."
  [^String s ^long max-bytes]
  (let [s (or s "")
        len (long (.length s))]
    (cond
      (> len max-bytes) true
      (<= (* 3 len) max-bytes) false
      :else (> (long (alength (.getBytes s StandardCharsets/UTF_8))) max-bytes))))

(defn close-stream!
  "Quietly closes the request's `:body-stream` (or an `InputStream` in `:body`),
  ignoring any error thrown while closing."
  [request]
  (let [stream (or (:body-stream request)
                   (when (instance? InputStream (:body request)) (:body request)))]
    (when (instance? InputStream stream)
      (try (.close ^InputStream stream) (catch Exception _ nil)))))

(defn read-body
  "Reads a request body as a UTF-8 string up to `max-bytes`, returning nil
  without allocating a String if it exceeds `max-bytes`. Closes any
  `InputStream` found in `:body-stream` or `:body`."
  [request ^long max-bytes]
  (let [stream (or (:body-stream request)
                   (when (instance? InputStream (:body request)) (:body request)))
        declared (:body-bytes request)]
    (cond
      (neg? max-bytes)
      (do (when stream (close-stream! request))
          nil)

      (and declared (> (long declared) max-bytes))
      (do (when stream (close-stream! request))
          nil)

      (instance? InputStream stream)
      (with-open [^InputStream in stream]
        (let [chunk-size (int (min 8192 (max 1 (inc max-bytes))))
              buf (byte-array chunk-size)
              out (ByteArrayOutputStream.)]
          (loop [total 0]
            (let [remaining (- (inc max-bytes) total)
                  to-read (int (min chunk-size remaining))
                  n (.read in buf 0 to-read)]
              (cond
                (= -1 n) (String. (.toByteArray out) StandardCharsets/UTF_8)
                (> (+ total n) max-bytes) nil
                :else (do (.write out buf 0 n)
                          (recur (+ total n))))))))

      :else
      (let [s (str (or (:body request) ""))]
        (when-not (utf8-exceeds? s max-bytes) s)))))

;; --- parsing -------------------------------------------------------------------

(def ^:private max-recursion-depth
  "Matches serde_json's default recursion limit across nested objects and arrays."
  128)

(declare pos)

(defn- syntax-error
  "serde_json's syntax error `msg` at the cursor's position, with the path
  serde was reading at (rendered against the request shape later)."
  [c msg]
  (let [[line col] (pos c)]
    (throw (ex-info msg {::syntax-at {:message msg :line line :col col :path (:path @c)}}))))

;; A small mutable cursor: index into the string, and the line and column of
;; the last character consumed (serde_json reports that position).
(defn- cursor [^String s]
  (volatile! {:s s :i 0 :line 1 :col 0 :path [] :remaining-depth max-recursion-depth}))

(defn- at [c] (let [{:keys [s i]} @c] (when (< i (count s)) (.charAt ^String s i))))

(defn- advance! [c]
  (vswap! c (fn [{:keys [s i line col] :as st}]
              (let [ch (.charAt ^String s i)]
                (if (= ch \newline)
                  (assoc st :i (inc i) :line (inc line) :col 0)
                  (assoc st :i (inc i) :col (inc col)))))))

(defn- pos [c] [(:line @c) (:col @c)])

(defn- skip-ws! [c]
  (while (#{\space \tab \newline \return} (at c)) (advance! c)))

(defn- eof-error [c what] (syntax-error c (str "EOF while parsing " what)))

(declare parse-value)

(defn- parse-literal [c word value]
  (doseq [expected word]
    (let [ch (at c)]
      (cond (nil? ch) (eof-error c "a value")
            (= ch expected) (advance! c)
            :else (do (advance! c) (syntax-error c "expected ident")))))
  value)

(defn- parse-number [c]
  (let [{:keys [s i]} @c
        start i]
    (when (= \- (at c)) (advance! c))
    (let [digit? #(and % (<= (int \0) (int %) (int \9)))]
      (cond
        (= \0 (at c)) (do (advance! c)
                          (when (digit? (at c)) (advance! c) (syntax-error c "invalid number")))
        (digit? (at c)) (while (digit? (at c)) (advance! c))
        (nil? (at c)) (eof-error c "a value")
        :else (do (advance! c) (syntax-error c "invalid number")))
      (let [frac? (= \. (at c))]
        (when frac?
          (advance! c)
          (if (digit? (at c))
            (while (digit? (at c)) (advance! c))
            (if (nil? (at c)) (eof-error c "a value") (do (advance! c) (syntax-error c "invalid number")))))
        (let [exp? (#{\e \E} (at c))]
          (when exp?
            (advance! c)
            (when (#{\+ \-} (at c)) (advance! c))
            (if (digit? (at c))
              (while (digit? (at c)) (advance! c))
              (if (nil? (at c)) (eof-error c "a value") (do (advance! c) (syntax-error c "invalid number")))))
          (let [text (subs s start (:i @c))]
            (if (or frac? exp?)
              (Double/parseDouble text)
              (let [n (bigint text)]
                (if (<= Long/MIN_VALUE n Long/MAX_VALUE) (long n) (double n))))))))))

(defn- parse-string [c]
  (advance! c)
  (let [sb (StringBuilder.)]
    (loop []
      (let [ch (at c)]
        (cond
          (nil? ch) (eof-error c "a string")
          (= ch \") (do (advance! c) (str sb))
          (= ch \\) (do (advance! c)
                        (let [e (at c)]
                          (when (nil? e) (eof-error c "a string"))
                          (advance! c)
                          (case e
                            \" (.append sb \") \\ (.append sb \\) \/ (.append sb \/)
                            \b (.append sb \backspace) \f (.append sb \formfeed)
                            \n (.append sb \newline) \r (.append sb \return) \t (.append sb \tab)
                            \u (let [hex (apply str (for [_ (range 4)]
                                                      (let [h (at c)]
                                                        (when (nil? h) (eof-error c "a string"))
                                                        (advance! c)
                                                        (when-not (re-matches #"[0-9a-fA-F]" (str h))
                                                          (syntax-error c "invalid escape"))
                                                        h)))]
                                 (.append sb (char (Integer/parseInt hex 16))))
                            (syntax-error c "invalid escape")))
                        (recur))
          (< (int ch) 0x20) (do (advance! c)
                                (syntax-error c "control character (\\u0000-\\u001F) found while parsing a string"))
          :else (do (.append sb ch) (advance! c) (recur)))))))

(defn- parse-array [c path ends]
  (advance! c)
  (skip-ws! c)
  (if (= \] (at c))
    (do (advance! c) [])
    (loop [acc [] idx 0]
      (let [v (parse-value c (conj path idx) ends)]
        (skip-ws! c)
        (case (at c)
          \, (do (advance! c) (skip-ws! c)
                 (if (= \] (at c))
                   (do (advance! c) (syntax-error c "trailing comma"))
                   (recur (conj acc v) (inc idx))))
          \] (do (advance! c) (conj acc v))
          nil (eof-error c "a list")
          (do (advance! c) (syntax-error c "expected `,` or `]`")))))))

(defn- parse-object [c path ends]
  (advance! c)
  (skip-ws! c)
  (if (= \} (at c))
    (do (advance! c) {})
    (loop [acc {}]
      (skip-ws! c)
      (case (at c)
        \" nil
        nil (eof-error c "an object")
        (do (advance! c) (syntax-error c "key must be a string")))
      (let [k (parse-string c)]
        (skip-ws! c)
        (case (at c)
          \: (advance! c)
          nil (eof-error c "an object")
          (do (advance! c) (syntax-error c "expected `:`")))
        (let [v (parse-value c (conj path k) ends)
              acc (assoc acc k v)]
          (vswap! ends update (conj path ::order) (fnil conj []) k)
          (skip-ws! c)
          (case (at c)
            \, (do (advance! c)
                   (vswap! c assoc :path (conj path ::key))
                   (skip-ws! c)
                   (if (= \} (at c))
                     (do (advance! c) (syntax-error c "trailing comma"))
                     (do (vswap! c assoc :path path) (recur acc))))
            \} (do (advance! c) acc)
            nil (do (vswap! c assoc :path (conj path ::key)) (eof-error c "an object"))
            (do (advance! c) (syntax-error c "expected `,` or `}`"))))))))

(defn- parse-container [c f]
  (let [rem (dec (long (:remaining-depth @c)))]
    (when (zero? rem)
      ;; serde_json peeks and reports the opening delimiter's position.
      (advance! c)
      (syntax-error c "recursion limit exceeded"))
    (vswap! c assoc :remaining-depth rem)
    (try
      (f)
      (finally
        (vswap! c update :remaining-depth inc)))))

(defn- parse-value [c path ends]
  (skip-ws! c)
  (vswap! c assoc :path path)
  ;; serde notices a value of the wrong kind on peeking at its first
  ;; character, reporting the position just before it.
  (vswap! ends assoc [::start path] (pos c))
  (let [ch (at c)
        v (cond
            (nil? ch) (eof-error c "a value")
            (= ch \{) (parse-container c #(parse-object c path ends))
            (= ch \[) (parse-container c #(parse-array c path ends))
            (= ch \") (parse-string c)
            (= ch \t) (parse-literal c "true" true)
            (= ch \f) (parse-literal c "false" false)
            (= ch \n) (parse-literal c "null" nil)
            (or (= ch \-) (<= (int \0) (int ch) (int \9))) (parse-number c)
            :else (do (advance! c) (syntax-error c "expected value")))]
    (vswap! ends assoc path (pos c))
    (vswap! c assoc :path (when (seq path) (pop path)))
    v))

(defn parse
  "Parses `s` as serde_json does. Returns `{:value .. :ends {path [line col]}}`,
  `path` a vector of keys and indexes; throws ex-info with `::syntax`, serde's
  message, for anything that isn't JSON."
  [^String s]
  (let [c (cursor (or s ""))
        ends (volatile! {})
        v (parse-value c [] ends)]
    (skip-ws! c)
    (when (at c)
      (advance! c)
      (syntax-error c "trailing characters"))
    {:value v :ends @ends}))

(defn read-json
  "`s` as skilj.json reads it; throws ex-info with `::syntax`, serde_json's
  message, for anything that isn't JSON."
  [^String s]
  (try (parse s)
       (catch clojure.lang.ExceptionInfo e
         (if-let [{:keys [message line col]} (::syntax-at (ex-data e))]
           (throw (ex-info message {::syntax (str message " at line " line " column " col)}))
           (throw e))))
  (json/read-str s))

;; --- decoding

(defn- display-path
  "The path serde_path_to_error shows for a position `raw` (keys and
  indexes, `::key` while looking for an object's next key), read against the
  request `shape`: a struct's fields by name, a sequence's elements as
  `[i]`, and inside a free-form value (`:any`) every object key as `?`."
  [shape raw]
  (loop [shape shape [seg & more :as segs] raw acc ""]
    (if (empty? segs)
      acc
      (let [join (fn [s] (cond (str/starts-with? s "[") (str acc s) (empty? acc) s :else (str acc "." s)))]
        (cond
          (= :any shape) (recur :any more (if (integer? seg) (join (str "[" seg "]")) (join "?")))
          (= ::key seg) acc
          (and (vector? shape) (= :array (first shape)))
          (recur (second shape) more (join (str "[" seg "]")))
          (map? shape)
          (if (integer? seg)
            (let [field (some-> (nth (:fields shape) seg nil) second)]
              (recur (or field :ignored) more (join (str "[" seg "]"))))
            (let [field (some (fn [[k sh]] (when (= k seg) sh)) (:fields shape))]
              (recur (or field :ignored) more (join (str seg)))))
          :else (recur :ignored more (join (if (integer? seg) (str "[" seg "]") (str seg)))))))))

(defn- path-str [path]
  (reduce (fn [acc seg]
            (if (integer? seg)
              (str acc "[" seg "]")
              (if (empty? acc) seg (str acc "." seg))))
          "" path))

(defn- unexpected [v]
  (cond (string? v) (str "string " (pr-str v))
        (boolean? v) (str "boolean `" v "`")
        (integer? v) (str "integer `" v "`")
        (float? v) (str "floating point `" (let [s (str v)] (if (str/ends-with? s ".0") (subs s 0 (- (count s) 2)) s)) "`")
        (map? v) "map"
        (sequential? v) "sequence"
        :else "null"))

(defn- fail [{:keys [ends value]} path msg]
  (let [v (get-in value path)
        [line col] (if (and (or (map? v) (sequential? v)) (str/starts-with? msg "invalid type"))
                     (get ends [::start path] [1 0])
                     (get ends path [1 0]))
        p (path-str (if (str/starts-with? msg "missing field") (vec path) path))]
    (throw (ex-info msg {::shape (str (when (seq p) (str p ": ")) msg " at line " line " column " col)}))))

(def ^:private expectations
  {:string "a string" :integer "i64" :boolean "a boolean" :array "a sequence"})

(defn- decode-at [parsed path v shape]
  (cond
    (= :any shape) v
    (#{:string :integer :boolean :array} shape)
    (if (case shape
          :string (string? v)
          :integer (integer? v)
          :boolean (boolean? v)
          :array (sequential? v))
      v
      (fail parsed path (str "invalid type: " (unexpected v) ", expected " (expectations shape))))

    (and (vector? shape) (= :enum (first shape)))
    (let [variants (rest shape)]
      (cond
        (not (string? v)) (fail parsed path (str "invalid type: " (unexpected v) ", expected enum "
                                                 (or (:name (meta shape)) "")))
        (some #{v} variants) v
        :else (fail parsed path (str "unknown variant `" v "`, expected "
                                     (if (= 2 (count variants))
                                       (str "`" (first variants) "` or `" (second variants) "`")
                                       (str "one of " (str/join ", " (map #(str "`" % "`") variants))))))))

    (= :timestamp shape)
    (cond
      (not (string? v)) (fail parsed path (str "invalid type: " (unexpected v) ", expected a timestamp string"))
      :else (if-let [message (ts/error v)] (fail parsed path message) v))

    (= :i32 shape)
    (cond
      (not (integer? v)) (fail parsed path (str "invalid type: " (unexpected v) ", expected i32"))
      (<= Integer/MIN_VALUE v Integer/MAX_VALUE) v
      :else (fail parsed path (str "invalid value: integer `" v "`, expected i32")))

    (and (vector? shape) (= :array (first shape)))
    (if (sequential? v)
      (vec (map-indexed (fn [i x] (decode-at parsed (conj path i) x (second shape))) v))
      (fail parsed path (str "invalid type: " (unexpected v) ", expected a sequence")))

    (map? shape)
    (let [{:keys [name fields]} shape]
      (cond
        (map? v)
        (let [declared (into {} (map (fn [[k field-shape required?]] [k [field-shape required?]])) fields)]
          ;; serde checks each field as it reads it, in the body's order, and
          ;; the missing ones after, in the struct's order.
          (doseq [k (get (:ends parsed) (conj path ::order) (keys v))
                  :let [[field-shape required?] (declared k)
                        x (get v k)]
                  :when (and field-shape (not (and (nil? x) (not required?))))]
            (decode-at parsed (conj path k) x field-shape))
          (doseq [[k _ required?] fields
                  :when (and required? (not (contains? v k)))]
            (fail parsed path (str "missing field `" k "`")))
          v)
        (sequential? v)
        ;; serde reads a struct from a sequence positionally.
        (do (doseq [[i [_ field-shape required?]] (map-indexed vector fields)]
              (if (< i (count v))
                (let [x (nth v i)]
                  (when-not (and (nil? x) (not required?))
                    (decode-at parsed (conj path i) x field-shape)))
                (fail parsed path (str "invalid length " i ", expected struct " name " with "
                                       (count fields) " elements"))))
            (when (> (count v) (count fields))
              (let [[line col] (get (:ends parsed) [::start (conj path (count fields))])
                    col (inc col)]
                (throw (ex-info "trailing characters"
                                {::syntax (str "trailing characters at line " line " column " col)}))))
            v)
        :else (fail parsed path (str "invalid type: " (unexpected v) ", expected struct " name))))))

(defn decode
  "The body `s` checked against `shape` - `{:name \"StructName\" :fields
  [[\"key\" shape required?] ..]}`, a field's shape `:any`, `:string`,
  `:integer`, `:boolean`, `[:array shape]` or a struct shape. Returns the
  body as skilj.json reads it (so numbers are read as skilj reads them);
  throws ex-info with `::syntax` or `::shape`, the message skilj-rest's
  extractor answers."
  [^String s shape]
  (let [parsed (try (parse s)
                    (catch clojure.lang.ExceptionInfo e
                      (if-let [{:keys [message line col path]} (::syntax-at (ex-data e))]
                        (let [p (display-path shape path)]
                          (throw (ex-info message {::syntax (str (when (seq p) (str p ": ")) message
                                                                 " at line " line " column " col)})))
                        (throw e))))]
    (decode-at parsed [] (:value parsed) shape)
    (json/read-str s)))
