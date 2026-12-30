(ns skilj.filters
  "Event filters, as skilj (Rust) checks and matches them (`valid_filters`,
  `matches_filters`): `{:field \"address.country\" :operator :equals :value
  \"NL\"}`, the field a top-level field or a two-segment dotted path, the
  value a string the operator interprets.

  Which operators a field takes follows its schema - its JSON type, and for
  strings its format:

  - string: equals, contains, is_like, in; greater_than and less_than when
    its format is date-time, date, partial-time or partial-date-time; near
    for geo-point (\"lat,lng\" within \"lat,lng,meters\"), similar_color for
    color (\"#rrggbb\" within \"#rrggbb,distance\"), in_subnet for ip (a CIDR)
  - integer, number: equals, greater_than, less_than, in
  - boolean: equals, in
  - an array of scalars: contains

  `in` takes candidates separated by commas; is_like is SQL LIKE (`%`, `_`).
  At most 32 filters, a value at most 4096 characters, an is_like pattern
  at most 1024."
  (:require [clojure.string :as str]
            [skilj.fields :as fields]
            [skilj.json :as json]
            [skilj.query :as q])
  (:import (java.net InetAddress)
           (java.time Instant LocalDate LocalDateTime LocalTime OffsetDateTime)
           (java.time.format DateTimeFormatter DateTimeFormatterBuilder)
           (java.time.temporal ChronoField)
           (java.util HashMap)))

(def operators
  {"equals" :equals "contains" :contains "is_like" :is-like "greater_than" :greater-than
   "less_than" :less-than "near" :near "similar_color" :similar-color "in_subnet" :in-subnet "in" :in})

(def max-filters 32)
(def max-value-chars 4096)
(def max-like-pattern-chars 1024)

(defn- chars-count ^long [^String s] (.codePointCount s 0 (count s)))

;; --- validity ------------------------------------------------------------------

(defn- classify
  "skilj's `classify`: a field schema as `{:scalar type :format f}`, `:list`
  (an array of scalars) or nil, following fewer than `fields/max-ref-depth`
  local `#/definitions/` `$ref` hops in `definitions`."
  ([schema definitions] (classify schema definitions 0))
  ([schema definitions depth]
   (when (and (< depth fields/max-ref-depth) (map? schema))
     (if (contains? schema "$ref")
       (when (map? definitions)
         (when-let [def-name (fields/ref-definition-name (get schema "$ref"))]
           (when-let [target (get definitions def-name)]
             (classify target definitions (inc depth)))))
       (let [t (fields/type-name (get schema "type"))]
         (cond
           (#{"string" "integer" "number" "boolean"} t)
           {:scalar t :format (let [f (get schema "format")] (when (string? f) f))}
           (= "array" t)
           (when (#{"string" "integer" "number" "boolean"}
                  (fields/type-name (get-in schema ["items" "type"])))
             :list)))))))

(defn- resolve-field [properties definitions field]
  (if-let [[_ outer inner] (re-matches #"([^.]*)\.(.*)" field)]
    (when (map? definitions)
      (when-let [def-name (fields/ref-definition-name (get-in properties [outer "$ref"]))]
        (get-in definitions [def-name "properties" inner])))
    (get properties field)))

(defn- operator-valid? [kind operator]
  (cond
    (= :list kind) (= :contains operator)
    (= "string" (:scalar kind))
    (or (#{:equals :contains :is-like :in} operator)
        (and (#{"date-time" "date" "partial-time" "partial-date-time"} (:format kind))
             (#{:greater-than :less-than} operator))
        (and (= "geo-point" (:format kind)) (= :near operator))
        (and (= "color" (:format kind)) (= :similar-color operator))
        (and (= "ip" (:format kind)) (= :in-subnet operator)))
    (#{"integer" "number"} (:scalar kind)) (boolean (#{:equals :greater-than :less-than :in} operator))
    (= "boolean" (:scalar kind)) (boolean (#{:equals :in} operator))
    :else false))

(defn valid?
  "skilj's `valid_filters`: whether every filter names a scalar (or
  list-of-scalar) field of `schema` (JSON text) with an operator its type
  takes, within the limits."
  [schema filters]
  (or (empty? filters)
      (and (<= (count filters) max-filters)
           (every? #(<= (chars-count (:value %)) max-value-chars) filters)
           (let [parsed (try (json/read-str schema) (catch Exception _ nil))
                 properties (get parsed "properties")
                 definitions (let [d (get parsed "definitions")] (when (map? d) d))]
             (and (map? properties)
                  (every? (fn [{:keys [field operator value]}]
                            (and (some-> (resolve-field properties definitions field)
                                         (classify definitions)
                                         (operator-valid? operator))
                                 (or (not= :is-like operator)
                                     (<= (chars-count value) max-like-pattern-chars))))
                          filters))))))

;; --- matching ------------------------------------------------------------------

(defn- set-bit! [^longs bits ^long j]
  (let [w (int (quot j 64))
        mask (bit-shift-left 1 (rem j 64))]
    (aset bits w (bit-or (aget bits w) mask))))

(defn- collapse-pattern ^long [^String pattern ^ints p]
  (let [pat-len (.length pattern)]
    (loop [idx (int 0)
           m (int 0)]
      (if (< idx pat-len)
        (let [cp (.codePointAt pattern idx)
              next-idx (unchecked-add-int idx (Character/charCount cp))]
          (if (and (== cp 37) (pos? m) (== (aget p (unchecked-dec-int m)) 37))
            (recur next-idx m)
            (do (aset p m cp)
                (recur next-idx (unchecked-inc-int m)))))
        (long m)))))

(defn- populate-masks!
  [^ints p ^long m ^longs percent ^longs any-char]
  (let [words (alength percent)
        limit (int m)]
    (loop [i (int 0)
           ^objects lits nil]
      (if (< i limit)
        (let [cp (aget p i)
              j (inc (long i))]
          (cond
            (== cp 37) (do (set-bit! percent j)
                           (recur (unchecked-inc-int i) lits))
            (== cp 95) (do (set-bit! any-char j)
                           (recur (unchecked-inc-int i) lits))
            :else
            (let [^objects table (or lits (object-array 129))]
              (if (< cp 128)
                (if-let [^longs existing (aget table cp)]
                  (set-bit! existing j)
                  (let [arr (long-array words)]
                    (aset table cp arr)
                    (set-bit! arr j)))
                (let [^HashMap upper (let [^HashMap u (aget table 128)]
                                       (if u
                                         u
                                         (let [hm (HashMap.)]
                                           (aset table (int 128) hm)
                                           hm)))
                      k (Integer/valueOf cp)]
                  (if-let [^longs existing (.get upper k)]
                    (set-bit! existing j)
                    (let [arr (long-array words)]
                      (.put upper k arr)
                      (set-bit! arr j)))))
              (recur (unchecked-inc-int i) table))))
        lits))))

(defn- literal-mask [^objects lits ^long cp]
  (if (< cp 128)
    (aget lits (int cp))
    (when-let [^HashMap upper (aget lits 128)]
      (.get upper (Integer/valueOf (int cp))))))

(defn- advance-row! [^longs cur ^longs nxt ^longs percent ^longs any-char ^longs lit]
  (let [words (alength cur)]
    (loop [w (int 0)
           carry 0]
      (when (< w words)
        (let [rw (aget cur w)
              shifted (bit-or (bit-shift-left rw 1) carry)
              next-carry (unsigned-bit-shift-right rw 63)
              matches (bit-or (aget any-char w) (if lit (aget lit w) 0))]
          (aset nxt w (bit-or (bit-and shifted matches)
                              (bit-and rw (aget percent w))))
          (recur (unchecked-inc-int w) next-carry))))))

(defn- propagate-percent! ^long [^longs nxt ^longs percent]
  (let [words (alength nxt)]
    (loop [w (int 0)
           carry 0
           any 0]
      (if (< w words)
        (let [nw (aget nxt w)
              shifted (bit-or (bit-shift-left nw 1) carry)
              next-carry (unsigned-bit-shift-right nw 63)
              nw2 (bit-or nw (bit-and shifted (aget percent w)))]
          (aset nxt w nw2)
          (recur (unchecked-inc-int w) next-carry (bit-or any nw2)))
        any))))

(defn- like?
  "SQL LIKE matcher over Unicode code points, matching Rust skilj's
  `like_matches` (`skilj-core/src/event_store/mod.rs:1863-1915`).

  Consecutive `%` (code point 37) are collapsed first so each `%` depends
  only on the immediately preceding non-`%` position. Uses a 1-indexed bit
  convention over the collapsed pattern `p` of length `m`: bit `j`
  (`0 <= j <= m`) is set when the prefix of `text` read so far matches
  `p[0..j-1]`, so pattern index `i` (`0 <= i < m`) sets bit `i + 1` in its
  mask. Initially bit `0` is set, and bit `1` is also set when `m > 0` and
  `p[0]` is `%`. Each text code point advances non-`%` positions from
  `j - 1` (carrying bit 63 across 64-bit words with unsigned shift) while
  keeping active `%` positions, then propagates `%` from the finalized
  preceding position. Stops early when no prefix remains active; matches
  when bit `m` is set at the end.

  Pattern and text are scanned by Unicode code point via `codePointAt` and
  `Character/charCount` (Rust `&str` is always valid UTF-8, so lone
  surrogates cannot occur there). The literal-mask table is allocated
  lazily on the first literal code point other than `%` or `_` as a
  129-slot array (slots 0..127 for ASCII literals; slot 128 lazily holding
  a `HashMap` for code points >= 128)."
  [^String text ^String pattern]
  (let [pat-len (.length pattern)
        text-len (.length text)]
    (if (zero? pat-len)
      (zero? text-len)
      (let [p (int-array (.codePointCount pattern 0 pat-len))
            m (collapse-pattern pattern p)]
        (if (and (== m 1) (== (aget p 0) 37))
          true
          (let [words (int (quot (+ m 64) 64))
                percent (long-array words)
                any-char (long-array words)
                ^objects lits (populate-masks! p m percent any-char)
                row (long-array words)
                next-row (long-array words)]
            (set-bit! row 0)
            (when (and (pos? m) (== (aget p 0) 37))
              (set-bit! row 1))
            (loop [idx (int 0)
                   ^longs cur row
                   ^longs nxt next-row]
              (if (< idx text-len)
                (let [cp (.codePointAt text idx)
                      next-idx (unchecked-add-int idx (Character/charCount cp))
                      ^longs lit (when lits (literal-mask lits cp))]
                  (advance-row! cur nxt percent any-char lit)
                  (if (zero? (propagate-percent! nxt percent))
                    false
                    (recur next-idx nxt cur)))
                (not (zero? (bit-and (unsigned-bit-shift-right (aget cur (int (quot m 64)))
                                                               (rem m 64))
                                     1)))))))))))

(def ^:private civil-date-time
  (-> (DateTimeFormatterBuilder.)
      (.appendPattern "uuuu-MM-dd'T'HH:mm:ss")
      (.optionalStart) (.appendFraction ChronoField/NANO_OF_SECOND 0 9 true) (.optionalEnd)
      (.toFormatter)))

(def ^:private civil-time
  (-> (DateTimeFormatterBuilder.)
      (.appendPattern "HH:mm:ss")
      (.optionalStart) (.appendFraction ChronoField/NANO_OF_SECOND 0 9 true) (.optionalEnd)
      (.toFormatter)))

(defn- parse-with [f s] (try (f s) (catch Exception _ nil)))

(defn- ordered? [^String a ^String b operator]
  (let [cmp (fn [x y] (let [c (compare x y)] (case operator :greater-than (pos? c) :less-than (neg? c) false)))
        try-pair (fn [parse] (let [x (parse-with parse a) y (parse-with parse b)] (when (and x y) [x y])))]
    (if-let [[x y] (or (try-pair #(.toInstant (OffsetDateTime/parse %)))
                       (try-pair #(LocalDateTime/parse % civil-date-time))
                       (try-pair #(LocalDate/parse %))
                       (try-pair #(LocalTime/parse % civil-time)))]
      (cmp x y)
      false)))

(defn- rust-f64
  "`s` parsed as Rust's `str::parse::<f64>` does: decimal digits with an
  optional sign, point and exponent, or inf, infinity or nan - no
  surrounding whitespace, hex or type suffixes."
  [s]
  (when (string? s)
    (cond
      (re-matches #"[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?" s) (Double/parseDouble s)
      (re-matches #"(?i)[+]?(inf|infinity)" s) Double/POSITIVE_INFINITY
      (re-matches #"(?i)-(inf|infinity)" s) Double/NEGATIVE_INFINITY
      (re-matches #"(?i)[+-]?nan" s) Double/NaN)))

(defn- trimmed-f64
  "A trimmed part of a filter value as a number, as Rust's `trim().parse::<f64>()`."
  [s]
  (rust-f64 (some-> s str/trim)))

(defn- near? [payload filter-value]
  (let [[lat1 lng1] (map trimmed-f64 (str/split payload #"," 2))
        [lat2 lng2 radius] (map trimmed-f64 (str/split filter-value #"," 3))]
    (if (and lat1 lng1 lat2 lng2 radius)
      (let [phi1 (Math/toRadians lat1) phi2 (Math/toRadians lat2)
            dphi (Math/toRadians (- lat2 lat1)) dlambda (Math/toRadians (- lng2 lng1))
            a (+ (Math/pow (Math/sin (/ dphi 2.0)) 2)
                 (* (Math/cos phi1) (Math/cos phi2) (Math/pow (Math/sin (/ dlambda 2.0)) 2)))
            distance (* 6371000.0 2.0 (Math/atan2 (Math/sqrt a) (Math/sqrt (- 1.0 a))))]
        (<= distance radius))
      false)))

(defn- hex-color [s]
  (let [s (str/trim s)]
    (when-let [[_ r g b] (re-matches #"#([0-9a-fA-F]{2})([0-9a-fA-F]{2})([0-9a-fA-F]{2})" s)]
      (mapv #(double (Integer/parseInt % 16)) [r g b]))))

(defn- similar-color? [payload filter-value]
  (let [[color distance] (str/split filter-value #"," 2)
        c1 (hex-color payload)
        c2 (some-> color hex-color)
        max-distance (some-> distance trimmed-f64)]
    (if (and c1 c2 max-distance)
      (<= (Math/sqrt (reduce + (map #(Math/pow (- %1 %2) 2) c1 c2))) max-distance)
      false)))

(defn- ip-literal
  "The address `s` names, strictly as Rust's `IpAddr` parses it: dotted
  IPv4 with four decimal parts, or an IPv6 literal - no host names."
  [s]
  (let [s (str/trim s)]
    (when (or (re-matches #"(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}" s)
              (and (str/includes? s ":") (re-matches #"[0-9a-fA-F:.]+" s)))
      (try (InetAddress/getByName s) (catch Exception _ nil)))))

(defn- in-subnet? [payload filter-value]
  (let [addr (ip-literal payload)
        [network prefix] (str/split (str/trim filter-value) #"/" 2)
        net (some-> network ip-literal)
        bits (some-> prefix str/trim (#(when (re-matches #"\d{1,3}" %) (Long/parseLong %))))]
    (if (and addr net bits
             (= (alength (.getAddress ^InetAddress addr)) (alength (.getAddress ^InetAddress net)))
             (<= bits (* 8 (alength (.getAddress ^InetAddress net)))))
      (let [a (BigInteger. 1 (.getAddress ^InetAddress addr))
            n (BigInteger. 1 (.getAddress ^InetAddress net))
            width (* 8 (alength (.getAddress ^InetAddress net)))
            shift (- width bits)]
        (= (.shiftRight a shift) (.shiftRight n shift)))
      false)))

(defn- any-of? [v filter-value]
  (if-let [s (q/scalar->string v)]
    (boolean (some #(= s %) (str/split filter-value #"," -1)))
    false))

(defn- field-value [payload field]
  (if-let [[_ outer inner] (re-matches #"([^.]*)\.(.*)" field)]
    (let [o (get payload outer)] (when (map? o) [(contains? o inner) (get o inner)]))
    [(contains? payload field) (get payload field)]))

(defn- matches-one? [payload {:keys [field operator value]}]
  (let [[present? v] (field-value payload field)]
    (cond
      (not present?) false
      (sequential? v) (and (= :contains operator) (boolean (some #(= value (q/scalar->string %)) v)))
      (string? v) (case operator
                    :equals (= v value)
                    :contains (str/includes? v value)
                    :is-like (like? v value)
                    (:greater-than :less-than) (ordered? v value operator)
                    :near (near? v value)
                    :similar-color (similar-color? v value)
                    :in-subnet (in-subnet? v value)
                    :in (any-of? v value))
      (number? v) (if (= :in operator)
                    (any-of? v value)
                    (let [a (double v) b (rust-f64 value)]
                      (if b
                        (case operator :equals (== a b) :greater-than (> a b) :less-than (< a b) false)
                        false)))
      (boolean? v) (case operator :equals (= (str v) value) :in (any-of? v value) false)
      :else false)))

(defn matches?
  "skilj's `matches_filters`: whether the event's payload (JSON text)
  satisfies every filter."
  [payload-json filters]
  (or (empty? filters)
      (let [payload (try (json/read-str payload-json) (catch Exception _ ::invalid))]
        (and (not= ::invalid payload)
             (every? #(matches-one? payload %) filters)))))
