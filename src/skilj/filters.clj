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
           (java.util.regex Pattern)))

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

(defn- like? [^String text ^String pattern]
  (let [regex (->> (str/replace pattern #"%+" "%")
                   (map (fn [c] (case c \% ".*" \_ "." (Pattern/quote (str c)))))
                   (apply str))]
    (.matches (.matcher (Pattern/compile regex Pattern/DOTALL) text))))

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
