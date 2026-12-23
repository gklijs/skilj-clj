(ns skilj.timestamp
  "Parsing timestamps as skilj does: jiff 0.2's `Timestamp::from_str`, the
  Temporal/RFC 3339 grammar it accepts (basic and extended formats, `T`, `t`
  or a space between date and time, an optional minute and second, a `.` or
  `,` fraction, `Z`/`z` or a numeric offset down to fractional seconds,
  bracketed RFC 9557 annotations), and the messages it rejects others with,
  so an invalid timestamp is reported in the same words."
  (:require [clojure.string :as str])
  (:import (java.time Instant LocalDate LocalDateTime ZoneOffset)))

(defn- fail [msg] (throw (ex-info msg {::error msg})))

(defmacro ^:private context
  "Runs `body`, prefixing any parse error with jiff's context message."
  [msg & body]
  `(try ~@body
        (catch clojure.lang.ExceptionInfo e#
          (if-let [inner# (::error (ex-data e#))]
            (fail (str ~msg ": " inner#))
            (throw e#)))))

(defn- byte-display
  "jiff's `escape::Byte`: the byte as Rust's `ascii::escape_default` shows
  it, hex digits upper case."
  [b]
  (let [b (bit-and b 0xff)]
    (cond
      (= b 0x20) " "
      (= b 0x09) "\\t"
      (= b 0x0a) "\\n"
      (= b 0x0d) "\\r"
      (= b 0x27) "\\'"
      (= b 0x22) "\\\""
      (= b 0x5c) "\\\\"
      (<= 0x21 b 0x7e) (str (char b))
      :else (format "\\x%02X" b))))

(defn- bytes-display
  "jiff's `escape::Bytes` Debug: quoted, ASCII escaped as Rust's
  `escape_ascii`, other characters as `escape_debug` leaves them."
  [^String s]
  (str "\""
       (apply str (map (fn [cp]
                         (cond
                           (zero? cp) "\\0"
                           (< cp 0x80) (let [d (byte-display cp)] (if (= d " ") " " d))
                           :else (String. (Character/toChars cp))))
                       (iterator-seq (.iterator (.codePoints s)))))
       "\""))

;; The input is the UTF-8 bytes; a position walks through them.

(defn- at [^bytes in pos] (when (< pos (alength in)) (bit-and (aget in pos) 0xff)))

(defn- digit? [b] (and b (<= (int \0) b (int \9))))

(defn- split!
  "The `n` bytes from `pos`, or jiff's end-of-input error `msg`."
  [^bytes in pos n msg]
  (when (> (+ pos n) (alength in)) (fail msg))
  (java.util.Arrays/copyOfRange in (int pos) (int (+ pos n))))

(defn- integer
  "jiff's `parse::bi64`: the digits as a number within `lo..=hi`."
  [^bytes digits what lo hi]
  (when (zero? (alength digits)) (fail "invalid number, no digits found"))
  (let [n (reduce (fn [n b]
                    (if (digit? b)
                      (+ (* n 10) (- b (int \0)))
                      (fail (str "invalid digit, expected 0-9 but got " (byte-display b)))))
                  0 digits)]
    (when-not (<= lo n hi)
      (fail (str "parameter '" what "' is not in the required range of " lo "..=" hi)))
    n))

(defn- fraction
  "An optional `.`/`,` fraction of at most nine digits: [nanos-or-nil pos]."
  [in pos]
  (if-not (#{(int \.) (int \,)} (some-> (at in pos) int))
    [nil pos]
    (let [start (inc pos)
          end (loop [p start] (if (and (< (- p start) 9) (digit? (at in p))) (recur (inc p)) p))]
      (when (= start end)
        (fail "found decimal after seconds component, but did not find any digits after decimal"))
      (let [digits (String. ^bytes (java.util.Arrays/copyOfRange ^bytes in (int start) (int end)) "US-ASCII")]
        [(* (Long/parseLong digits) (long (Math/pow 10 (- 9 (count digits))))) end]))))

(defn- year [in pos]
  (let [sign (some-> (at in pos) char #{\+ \-})]
    (if sign
      (let [digits (split! in (inc pos) 6 "expected six digit year (because of a leading sign), but found end of input")
            y (context "failed to parse six digit integer as year" (integer digits "year" -9999 9999))]
        (when (and (zero? y) (= \- sign))
          (fail "year zero must be written without a sign or a positive sign, but not a negative sign"))
        [(if (= \- sign) (- y) y) (+ pos 7)])
      (let [digits (split! in pos 4 "expected four digit year (or leading sign for six digit year), but found end of input")]
        [(context "failed to parse four digit integer as year" (integer digits "year" -9999 9999))
         (+ pos 4)]))))

(defn- two-digits [in pos what lo hi]
  (let [digits (split! in pos 2 (str "expected two digit " what ", but found end of input"))]
    [(context (str "failed to parse two digit integer as " what) (integer digits what lo hi))
     (+ pos 2)]))

(defn- date-separator [in pos extended?]
  (if extended?
    (let [b (at in pos)]
      (cond (nil? b) (fail "expected `-` separator, but found end of input")
            (not= b (int \-)) (fail (str "expected `-` separator, but found `" (byte-display b) "`"))
            :else (inc pos)))
    (if (= (some-> (at in pos) int) (int \-))
      (fail "expected no separator since none was found after the year, but found a `-` separator")
      pos)))

(defn- days-in-month [y m] (.lengthOfMonth (LocalDate/of (int y) (int m) 1)))

(defn- date-spec [in pos]
  (let [[y pos] (year in pos)
        extended? (= (some-> (at in pos) int) (int \-))
        pos (context "failed to parse separator after year" (date-separator in pos extended?))
        [m pos] (two-digits in pos "month" 1 12)
        pos (context "failed to parse separator after month" (date-separator in pos extended?))
        [d pos] (two-digits in pos "day" 1 31)]
    (when (> d (days-in-month y m))
      (fail (str "parsed date is not valid: parameter 'day' for `" (format "%04d-%02d" y m)
                 "` is invalid, must be in range `1..=" (days-in-month y m) "`")))
    [{:year y :month m :day d} pos]))

(defn- time-separator
  "[component-follows? pos]"
  [in pos extended?]
  (if extended?
    (if (= (some-> (at in pos) int) (int \:)) [true (inc pos)] [false pos])
    [(and (digit? (at in pos)) (digit? (at in (inc pos)))) pos]))

(defn- time-spec [in pos]
  (let [[h pos] (two-digits in pos "hour" 0 23)
        extended? (= (some-> (at in pos) int) (int \:))
        [minute? pos] (time-separator in pos extended?)]
    (if-not minute?
      [{:hour h :minute 0 :second 0 :nano 0} pos]
      (let [[mi pos] (two-digits in pos "minute" 0 59)
            [second? pos] (time-separator in pos extended?)]
        (if-not second?
          [{:hour h :minute mi :second 0 :nano 0} pos]
          (let [[s pos] (two-digits in pos "second" 0 60)
                [nanos pos] (context "failed to parse fractional seconds in time" (fraction in pos))]
            [{:hour h :minute mi :second (min s 59) :nano (or nanos 0)} pos]))))))

(defn- offset-component [in pos what lo hi end-msg]
  (context (str "failed to parse " what " in UTC numeric offset")
    [(context (str "failed to parse " what " (requires a two digit integer)")
       (integer (try (split! in pos 2 end-msg)
                     (catch clojure.lang.ExceptionInfo e
                       ;; The end-of-input error isn't under the "requires" context.
                       (throw (ex-info "end" {::end (::error (ex-data e))}))))
                (str "time zone offset " what) lo hi))
     (+ pos 2)]))

(defn- offset-part
  "An offset component, the end-of-input error carrying only the outer
  context, as jiff's does."
  [in pos what lo hi end-msg]
  (try (offset-component in pos what lo hi end-msg)
       (catch clojure.lang.ExceptionInfo e
         (if-let [end (::end (ex-data e))]
           (fail (str "failed to parse " what " in UTC numeric offset: " end))
           (throw e)))))

(defn- offset
  "An optional offset: [offset-or-nil pos]; an offset is `{:zulu true}` or
  `{:sign :hours :minutes :seconds :nanos}`."
  [in pos]
  (let [b (some-> (at in pos) char)]
    (cond
      (#{\Z \z} b) [{:zulu true} (inc pos)]
      (#{\+ \-} b)
      (let [sign (if (= \- b) -1 1)
            [hours pos] (offset-part in (inc pos) "hours" -25 25 "expected two digit hour after sign, but found end of input")
            extended? (= (some-> (at in pos) int) (int \:))
            [minute? pos] (time-separator in pos extended?)]
        (if-not minute?
          [{:sign sign :hours hours} pos]
          (let [[minutes pos] (offset-part in pos "minutes" -59 59 "expected two digit minute after hours, but found end of input")
                [second? pos] (time-separator in pos extended?)]
            (if-not second?
              [{:sign sign :hours hours :minutes minutes} pos]
              (let [[seconds pos] (offset-part in pos "seconds" -59 59 "expected two digit second after minutes, but found end of input")
                    [nanos pos] (context "failed to parse fractional seconds in UTC numeric offset" (fraction in pos))]
                [{:sign sign :hours hours :minutes minutes :seconds seconds :nanos nanos} pos])))))
      :else [nil pos])))

(defn- fraction-str [nanos]
  (str/replace (format "%09d" nanos) #"0+$" ""))

(defn- annotations
  "Bracketed RFC 9557 annotations, accepted and skipped: [tz-or-nil pos].
  Only the commonest malformed ones get jiff's own message."
  [^bytes in pos]
  (if-not (= (at in pos) (int \[))
    [nil pos]
    (let [s (String. in (int pos) (int (- (alength in) pos)) "UTF-8")
          m (re-find #"^(?:\[!?[A-Za-z_.][^\[\]]*\])+" s)
          b (at in (cond-> (inc pos) (= (at in (inc pos)) (int \!)) inc))]
      (cond
        m [(some (fn [[_ a]] (when-not (str/includes? a "=") (str "[" a "]"))) (re-seq #"\[(!?[^\[\]]*)\]" m))
           (+ pos (alength (.getBytes ^String m "UTF-8")))]
        (nil? b) (fail "expected the start of an RFC 9557 annotation or IANA time zone component name, but found end of input instead")
        (not (or (<= (int \a) b (int \z)) (<= (int \A) b (int \Z)) (= b (int \_)) (= b (int \.))))
        (fail (str "expected ASCII alphabetic byte (or underscore or period) at the start of an RFC 9557 annotation "
                   "or time zone component name, but found `" (byte-display b) "` instead"))
        :else (fail (str "failed to parse RFC 9557 annotation in " (bytes-display s)))))))

(defn- offset-display
  "jiff's `Offset` display: hours, then minutes and seconds when not zero."
  [seconds]
  (let [a (abs seconds) h (quot a 3600) m (quot (rem a 3600) 60) sec (rem a 60)]
    (str (if (neg? seconds) "-" "+") (format "%02d" h)
         (when (or (pos? m) (pos? sec)) (format ":%02d" m))
         (when (pos? sec) (format ":%02d" sec)))))

(defn- display
  "jiff's display of what was parsed, for its unparsed-input error."
  [{:keys [year month day]} time off tz]
  (str (if (<= 0 year 9999) (format "%04d" year) (format "%s%06d" (if (neg? year) "-" "+") (abs year)))
       (format "-%02d-%02d" month day)
       (when time
         (str "T" (format "%02d:%02d:%02d" (:hour time) (:minute time) (:second time))
              (when (pos? (:nano time)) (str "." (fraction-str (:nano time))))))
       (when off
         (if (:zulu off)
           "Z"
           (let [{:keys [sign hours minutes seconds nanos]} off]
             (str (if (neg? sign) "-" "+") (format "%02d" hours)
                  (when minutes (format ":%02d" minutes))
                  (when seconds (str (when-not minutes ":00") (format ":%02d" seconds)))
                  (when (and nanos (pos? nanos))
                    (str (when-not minutes ":00") (when-not seconds ":00") "." (fraction-str nanos)))))))
       tz))

(defn parse
  "The Instant `s` denotes, or throws ex-info whose message is jiff's."
  ^Instant [^String s]
  (let [in (.getBytes s "UTF-8")
        [date pos] (date-spec in 0)
        sep (some-> (at in pos) char)
        [time off pos] (if (#{\space \T \t} sep)
                         (let [[time pos] (time-spec in (inc pos))
                               [off pos] (offset in pos)]
                           [time off pos])
                         [nil nil pos])
        [tz pos] (annotations in pos)]
    (when (< pos (alength in))
      (fail (str "parsed value '" (display date time off tz) "', but unparsed input "
                 (bytes-display (String. in (int pos) (int (- (alength in) pos)) "UTF-8"))
                 " remains (expected no unparsed input)")))
    (when-not time (fail "failed to find time component, which is required for parsing a timestamp"))
    (when-not off (fail "failed to find offset component, which is required for parsing a timestamp"))
    (let [{:keys [sign hours minutes seconds nanos]} off
          offset-seconds (if (:zulu off)
                           0
                           (* sign (+ (* 3600 hours) (* 60 (or minutes 0)) (or seconds 0)
                                      (if (and nanos (>= nanos 500000000)) 1 0))))
          ldt (LocalDateTime/of (int (:year date)) (int (:month date)) (int (:day date))
                                (int (:hour time)) (int (:minute time)) (int (:second time)) (int (:nano time)))]
      (let [unix (- (.toEpochSecond ldt ZoneOffset/UTC) offset-seconds)]
        (when-not (<= -377705023201 unix 253402207200)
          (let [o (offset-display offset-seconds)]
            (fail (str "failed to convert civil datetime to timestamp with offset " o
                       ": converting datetime with time zone offset `" o "` to timestamp overflowed: parameter "
                       "'Unix timestamp seconds' is not in the required range of -377705023201..=253402207200"))))
        (Instant/ofEpochSecond unix (:nano time))))))

(defn error
  "jiff's message for `s` when it isn't a timestamp, else nil."
  [s]
  (try (parse s) nil
       (catch clojure.lang.ExceptionInfo e (or (::error (ex-data e)) (throw e)))))
