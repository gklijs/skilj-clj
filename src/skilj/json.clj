(ns skilj.json
  "JSON as skilj (Rust) writes it: compact, object keys sorted by their UTF-8
  bytes - what serde_json's default `Value` (a BTreeMap) produces. Payloads are
  stored as this text, so the same payload written from Clojure or from Rust
  is the same string. Numbers and strings are written as serde_json writes
  them too (see `number-text`; a control character as `\\n` or `\\u001f`)."
  (:require [clojure.string :as str]
            [jsonista.core :as j])
  (:import (com.fasterxml.jackson.core JsonGenerator)
           (com.fasterxml.jackson.core.json JsonWriteFeature)
           (com.fasterxml.jackson.databind ObjectMapper)
           (java.math BigDecimal BigInteger)
           (java.nio.charset StandardCharsets)
           (java.util Arrays Comparator Locale)))

;; --- numbers -----------------------------------------------------------------

(defn- shortest-digits
  "The fewest significant digits that read back as `d` (positive, finite),
  and the position of the decimal point: d ~ 0.DIGITS x 10^point. At each
  length both neighbours of the exact value are tried - the narrow gap below
  a power of two can leave only the one above - and the closer one wins,
  the even one on a tie."
  [^double d]
  (let [exact (.stripTrailingZeros (BigDecimal. d))
        digits (str (.unscaledValue exact))
        n (count digits)
        point (- n (.scale exact))
        reads-back? (fn [^BigInteger m e]
                      (= d (Double/parseDouble (str m "e" e))))
        trimmed (fn [^String ds pt] [(.replaceAll ds "0+$" "") pt])]
    (loop [p 1]
      (if (>= p n)
        (trimmed digits point)
        (let [lo (BigInteger. (subs digits 0 p))
              hi (.add lo BigInteger/ONE)
              e (- point p)
              lo-ok (reads-back? lo e)
              hi-ok (reads-back? hi e)
              hi-digits (str hi)
              hi-result (if (> (count hi-digits) p)
                          (trimmed hi-digits (inc point))
                          (trimmed hi-digits point))]
          (cond
            (and lo-ok hi-ok)
            (let [c (.compareTo (BigDecimal. (str "0." (subs digits p))) (BigDecimal. "0.5"))]
              (cond (neg? c) (trimmed (str lo) point)
                    (pos? c) hi-result
                    (even? (.intValue (.mod lo BigInteger/TEN))) (trimmed (str lo) point)
                    :else hi-result))
            lo-ok (trimmed (str lo) point)
            hi-ok hi-result
            :else (recur (inc p))))))))

(defn double-text
  "A double as serde_json writes it (ryu): the shortest digits that read back
  as the same double, `.0` on a whole number below 10^16, plain decimals down
  to 0.0001, scientific notation (`1e+16`, `1.5e-7`) beyond. The same layout
  as skilj's `extract_plain_tags` SQL function."
  ^String [^double d]
  (cond
    (or (Double/isNaN d) (Double/isInfinite d))
    (throw (ex-info "JSON has no NaN or infinity" {:skilj/error :invalid-number :value d}))

    (zero? d) (if (neg? (Math/copySign 1.0 d)) "-0.0" "0.0")

    :else
    (let [sign (if (neg? d) "-" "")
          [m kk] (shortest-digits (Math/abs d))
          l (count m)
          exponent (fn [] (str (if (>= (dec kk) 0) "e+" "e") (dec kk)))]
      (str sign
           (cond
             (and (<= 0 (- kk l)) (<= kk 16)) (str m (apply str (repeat (- kk l) "0")) ".0")
             (and (< 0 kk) (<= kk 16)) (str (subs m 0 kk) "." (subs m kk))
             (and (< -5 kk) (<= kk 0)) (str "0." (apply str (repeat (- kk) "0")) m)
             (= 1 l) (str m (exponent))
             :else (str (subs m 0 1) "." (subs m 1) (exponent)))))))

(def ^:private u64-max (BigInteger. "18446744073709551615"))
(def ^:private i64-min (BigInteger/valueOf Long/MIN_VALUE))

(defn number-text
  "A number as serde_json reads and writes it: an integer within the i64/u64
  range as its digits, anything else (a fraction, a larger integer) as a
  double - see `double-text`."
  ^String [n]
  (cond
    (or (instance? Long n) (instance? Integer n) (instance? Short n) (instance? Byte n)) (str n)
    (or (instance? BigInteger n) (instance? clojure.lang.BigInt n))
    (let [b (biginteger n)]
      (if (and (<= (.compareTo b u64-max) 0) (>= (.compareTo b i64-min) 0))
        (str b)
        (double-text (.doubleValue b))))
    :else (double-text (double n))))

(def ^:private number-encoders
  (into {} (map (fn [c] [c (fn [n ^JsonGenerator gen] (.writeNumber gen (number-text n)))]))
        [Double Float BigDecimal BigInteger clojure.lang.BigInt clojure.lang.Ratio]))

(defn- serde-escapes
  "`mapper` escaping a control character as serde_json does: `\\u001f`, with
  lowercase hex digits, where Jackson writes `\\u001F`. The other escapes
  (`\\\"`, `\\\\`, `\\b`, `\\t`, `\\n`, `\\f`, `\\r`, nothing else) are already serde's."
  ^ObjectMapper [^ObjectMapper mapper]
  (.configure (.getFactory mapper) (.mappedFeature JsonWriteFeature/WRITE_HEX_UPPER_CASE) false)
  mapper)

(def ^:private string-keys (serde-escapes (j/object-mapper {:encoders number-encoders})))
(def ^:private keyword-keys (serde-escapes (j/object-mapper {:decode-key-fn true :encoders number-encoders})))

(def ^:private utf8-order
  (reify Comparator
    (compare [_ a b]
      (Arrays/compareUnsigned (.getBytes ^String a StandardCharsets/UTF_8)
                              (.getBytes ^String b StandardCharsets/UTF_8)))))

(defn- key-str [k]
  (cond
    (keyword? k) (if-let [n (namespace k)] (str n "/" (name k)) (name k))
    (string? k) k
    :else (str k)))

(defn canonical
  "`x` with every map turned into a map sorted the way serde_json sorts, with
  string keys."
  [x]
  (cond
    (map? x) (into (sorted-map-by utf8-order)
                   (map (fn [[k v]] [(key-str k) (canonical v)]))
                   x)
    (or (sequential? x) (set? x)) (mapv canonical x)
    :else x))

(defn write-str
  "Compact JSON with sorted keys."
  ^String [x]
  (j/write-value-as-string (canonical x) string-keys))

(defn write-ordered
  "Compact JSON keeping each map's own iteration order - for response
  envelopes, whose fields skilj writes in declaration order. Build them with
  `array-map`, and pass payloads through `canonical` first."
  ^String [x]
  (j/write-value-as-string x string-keys))

(defn write-pretty
  "JSON as serde_json's `to_string_pretty` writes a `Value`: sorted keys, two
  spaces per level, `[]` and `{}` when empty."
  (^String [x] (write-pretty (canonical x) ""))
  (^String [x indent]
   (let [deeper (str indent "  ")
         block (fn [open close items] (str open "\n" deeper (str/join (str ",\n" deeper) items) "\n" indent close))]
     (cond
       (and (map? x) (seq x)) (block "{" "}" (map (fn [[k v]] (str (write-str k) ": " (write-pretty v deeper))) x))
       (and (sequential? x) (seq x)) (block "[" "]" (map #(write-pretty % deeper) x))
       :else (write-str x)))))

(defn read-str
  "Parses JSON with string keys - how tag mappings and queries address fields."
  [^String s]
  (when s (j/read-value s string-keys)))

(defn read-keywordized
  "Parses JSON with keyword keys - how payloads and states are handed to
  application code."
  [^String s]
  (when s (j/read-value s keyword-keys)))
