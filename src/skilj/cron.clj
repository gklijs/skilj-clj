(ns skilj.cron
  "The cron expressions an event type's schedule is written in, evaluated as
  skilj (Rust) evaluates them, so every instance - Rust or Clojure - agrees on
  which occurrences are due.

  The dialect is that of the `jiff-cron` crate, as Rust uses it: 6 or 7 fields,
  `sec min hour day-of-month month day-of-week [year]`, in UTC, e.g.
  `\"0 0 3 * * *\"` for 03:00 every day. A field is `*`, a number, a range
  `a-b`, a step `x/n` (from a number, `*` or a range), or a list of those
  separated by commas. Months and days of the week also take names (`JAN`,
  `mon-fri`, case-insensitive). Days of the week run 1 (Sunday) to 7
  (Saturday). Day of month and day of week may also be `?`, and both must
  match. Years run 1970 to 2100. `@yearly`, `@monthly`, `@weekly`, `@daily`
  and `@hourly` are shorthands.

  The parser follows `jiff-cron`'s grammar to the letter, quirks included
  (whitespace around a number is allowed, so `1 - 5` is a range), so an
  expression parses here exactly when it parses in Rust."
  (:require [clojure.string :as str])
  (:import (java.time Instant LocalDate LocalDateTime YearMonth ZoneOffset)
           (java.time.temporal ChronoUnit)))

;; --- parsing ---------------------------------------------------------------
;;
;; Parsers take the input and a position, and return [value position] or nil:
;; ordered choice with backtracking, as winnow's combinators behave.

(defn- ws [^String s pos]
  (loop [p pos]
    (if (and (< p (count s)) (#{\space \tab \return \newline} (.charAt s p)))
      (recur (inc p))
      p)))

(defn- run-of [^String s pos pred]
  (loop [p pos]
    (if (and (< p (count s)) (pred (.charAt s p))) (recur (inc p)) p)))

(defn- ascii-digit? [c] (<= (int \0) (int c) (int \9)))
(defn- ascii-alpha? [c] (or (<= (int \a) (int c) (int \z)) (<= (int \A) (int c) (int \Z))))

(defn- literal [^String s pos ^String lit]
  (when (.startsWith s lit pos) [lit (+ pos (count lit))]))

(defn- ordinal [^String s pos]
  (let [p (ws s pos)
        e (run-of s p ascii-digit?)]
    (when (> e p)
      (let [n (bigint (subs s p e))]
        (when (<= n 4294967295) [(long n) (ws s e)])))))

(defn- name-token [^String s pos]
  (let [p (ws s pos)
        e (run-of s p ascii-alpha?)]
    (when (> e p) [(subs s p e) (ws s e)])))

(defn- pair [s pos left sep right make]
  (when-let [[a p] (left s pos)]
    (when-let [[_ p] (literal s p sep)]
      (when-let [[b p] (right s p)]
        [(make a b) p]))))

(defn- choice [s pos & parsers]
  (some #(% s pos) parsers))

(defn- specifier [s pos]
  (choice s pos
          (fn [s pos] (when-let [[_ p] (literal s pos "*")] [[:all] p]))
          (fn [s pos] (pair s pos ordinal "-" ordinal (fn [a b] [:range a b])))
          (fn [s pos] (when-let [[n p] (ordinal s pos)] [[:point n] p]))
          (fn [s pos] (pair s pos name-token "-" name-token (fn [a b] [:named-range a b])))))

(defn- specifier-with-any [s pos]
  (choice s pos
          (fn [s pos] (when-let [[_ p] (literal s pos "?")] [[:all] p]))
          specifier))

(defn- root-specifier [spec]
  (fn [s pos]
    (choice s pos
            (fn [s pos] (pair s pos spec "/" ordinal (fn [a step] [:period a step])))
            (fn [s pos] (when-let [[a p] (spec s pos)] [[:spec a] p]))
            (fn [s pos] (when-let [[n p] (name-token s pos)] [[:named-point n] p])))))

(defn- field-parser
  "One field: a comma separated list of root specifiers, with whitespace
  around it. A comma not followed by a specifier is left unconsumed."
  [root]
  (fn [s pos]
    (when-let [[first-spec p] (root s (ws s pos))]
      (loop [specs [first-spec] p p]
        (if-let [[spec p'] (some-> (literal s p ",") second (->> (root s)))]
          (recur (conj specs spec) p')
          [specs (ws s p)])))))

(def ^:private plain-field (field-parser (root-specifier specifier)))
(def ^:private field-with-any (field-parser (root-specifier specifier-with-any)))

;; --- fields ----------------------------------------------------------------

(def ^:private days-of-week
  {"sun" 1 "sunday" 1 "mon" 2 "monday" 2 "tue" 3 "tues" 3 "tuesday" 3 "wed" 4
   "wednesday" 4 "thu" 5 "thurs" 5 "thursday" 5 "fri" 6 "friday" 6 "sat" 7 "saturday" 7})

(def ^:private month-names
  {"jan" 1 "january" 1 "feb" 2 "february" 2 "mar" 3 "march" 3 "apr" 4 "april" 4
   "may" 5 "jun" 6 "june" 6 "jul" 7 "july" 7 "aug" 8 "august" 8 "sep" 9
   "september" 9 "oct" 10 "october" 10 "nov" 11 "november" 11 "dec" 12 "december" 12})

(def ^:private units
  {:second {:min 0 :max 59}
   :minute {:min 0 :max 59}
   :hour {:min 0 :max 23}
   :day {:min 1 :max 31}
   :month {:min 1 :max 12 :names month-names}
   :weekday {:min 1 :max 7 :names days-of-week}
   :year {:min 1970 :max 2100}})

(defn- valid-ordinal [{:keys [min max]} n]
  (when (<= min n max) n))

(defn- from-name [{:keys [names]} n]
  (get names (str/lower-case n)))

(defn- span [unit a b]
  (let [a (valid-ordinal unit a) b (valid-ordinal unit b)]
    (when (and a b (<= a b)) (range a (inc b)))))

(defn- spec-ordinals [{:keys [min max] :as unit} [kind a b]]
  (case kind
    :all (range min (inc max))
    :point [a]
    :range (span unit a b)
    :named-range (let [a (from-name unit a) b (from-name unit b)]
                   (when (and a b) (span unit a b)))))

(defn- root-ordinals [{:keys [max] :as unit} [kind a b]]
  (case kind
    :spec (spec-ordinals unit a)
    :named-point (some-> (from-name unit a) vector)
    :period (when (<= 1 b max)
              (when-let [base (if (= :point (first a))
                                (some-> (valid-ordinal unit (second a)) (range (inc max)))
                                (spec-ordinals unit a))]
                (take-nth b base)))))

(defn- field-ordinals
  "The ordinals a field's specifiers select, or nil when one is invalid."
  [unit-key specs]
  (let [unit (units unit-key)]
    (reduce (fn [acc spec]
              (let [ords (root-ordinals unit spec)]
                (if (and ords (every? #(valid-ordinal unit %) ords))
                  (into acc ords)
                  (reduced nil))))
            (sorted-set) specs)))

(defn- all-of [unit-key]
  (let [{:keys [min max]} (units unit-key)] (apply sorted-set (range min (inc max)))))

(defn- fields-with [overrides]
  (merge (into {} (map (juxt identity all-of)) (keys units))
         (into {} (map (fn [[k v]] [k (sorted-set v)])) overrides)))

(def ^:private shorthands
  [["@yearly" {:second 0 :minute 0 :hour 0 :day 1 :month 1}]
   ["@monthly" {:second 0 :minute 0 :hour 0 :day 1}]
   ["@weekly" {:second 0 :minute 0 :hour 0 :weekday 1}]
   ["@daily" {:second 0 :minute 0 :hour 0}]
   ["@hourly" {:second 0 :minute 0}]])

(defn- shorthand [s pos]
  (let [p (ws s pos)]
    (some (fn [[kw fields]]
            (when-let [[_ p] (literal s p kw)] [(fields-with fields) (ws s p)]))
          shorthands)))

(defn- longhand [^String s pos]
  (loop [[[unit-key parser] & more] [[:second plain-field] [:minute plain-field] [:hour plain-field]
                                     [:day field-with-any] [:month plain-field]
                                     [:weekday field-with-any]]
         fields {} p pos]
    (if unit-key
      (when-let [[specs p] (parser s p)]
        (when-let [ords (field-ordinals unit-key specs)]
          (recur more (assoc fields unit-key ords) p)))
      (let [years (when-let [[specs p'] (plain-field s p)]
                    (when-let [ords (field-ordinals :year specs)] [ords p']))
            [years p] (or years [(all-of :year) p])]
        (when (= p (count s))
          [(assoc fields :year years) p])))))

(defn parse
  "The schedule `expression` describes, or nil when it isn't a valid
  expression."
  [^String expression]
  (when (string? expression)
    (when-let [[fields p] (or (shorthand expression 0) (longhand expression 0))]
      (when (= p (count expression)) fields))))

(defn valid? [expression] (some? (parse expression)))

;; --- occurrences -----------------------------------------------------------

(defn- weekday ^long [^LocalDate d]
  (inc (mod (.getValue (.getDayOfWeek d)) 7)))

(defn- search
  "The first (`up`) or last (`down`) second matching `fields`, not before
  (`up`) or not after (`down`) `bound`, a LocalDateTime at whole seconds."
  [fields ^LocalDateTime bound direction]
  (let [up? (= :up direction)
        candidates (fn [unit-key tight? current]
                     (let [ords (fields unit-key)]
                       (if tight?
                         (if up? (subseq ords >= current) (rsubseq ords <= current))
                         (if up? (seq ords) (rseq ords)))))
        b [(.getYear bound) (.getMonthValue bound) (.getDayOfMonth bound)
           (.getHour bound) (.getMinute bound) (.getSecond bound)]]
    (first
     (for [y (candidates :year true (b 0))
           :let [ty (= y (b 0))]
           m (candidates :month ty (b 1))
           :let [tm (and ty (= m (b 1)))
                 days-in (.lengthOfMonth (YearMonth/of (int y) (int m)))]
           d (candidates :day tm (b 2))
           :when (<= d days-in)
           :when (contains? (fields :weekday) (weekday (LocalDate/of (int y) (int m) (int d))))
           :let [td (and tm (= d (b 2)))]
           h (candidates :hour td (b 3))
           :let [th (and td (= h (b 3)))]
           mi (candidates :minute th (b 4))
           :let [tmi (and th (= mi (b 4)))]
           s (candidates :second tmi (b 5))]
       (.toInstant (LocalDateTime/of (int y) (int m) (int d) (int h) (int mi) (int s))
                   ZoneOffset/UTC)))))

(defn- utc-seconds ^LocalDateTime [^Instant t]
  (LocalDateTime/ofInstant (.truncatedTo t ChronoUnit/SECONDS) ZoneOffset/UTC))

(defn- whole-second? [^Instant t] (zero? (.getNano t)))

(defn- matches-ignoring-weekday?
  "jiff-cron's shortcut for an instant with a fraction of a second: the
  instant rounded to the second is taken when its second, minute, hour, day,
  month and year match - the day of the week isn't checked."
  [fields ^LocalDateTime t]
  (and (contains? (fields :second) (.getSecond t))
       (contains? (fields :minute) (.getMinute t))
       (contains? (fields :hour) (.getHour t))
       (contains? (fields :day) (.getDayOfMonth t))
       (contains? (fields :month) (.getMonthValue t))
       (contains? (fields :year) (.getYear t))))

(defn- utc ^Instant [^LocalDateTime t] (.toInstant t ZoneOffset/UTC))

(defn- next-after [fields ^Instant instant]
  (let [ceil (.plusSeconds (utc-seconds instant) 1)]
    (if (and (not (whole-second? instant)) (matches-ignoring-weekday? fields ceil))
      (utc ceil)
      (search fields ceil :up))))

(defn- previous-before [fields ^Instant instant]
  (let [floor (utc-seconds instant)]
    (cond
      (whole-second? instant) (search fields (.minusSeconds floor 1) :down)
      (matches-ignoring-weekday? fields floor) (utc floor)
      :else (search fields floor :down))))

(defn next-occurrence-after
  "The first occurrence of `schedule` (an expression) strictly after the
  Instant `instant`, or nil when there is none or the expression doesn't
  parse - skilj's `next_occurrence_after`."
  [schedule ^Instant instant]
  (when-let [fields (parse schedule)]
    (next-after fields instant)))

(defn latest-occurrence-at-or-before
  "The last occurrence of `schedule` at or before `instant`, or nil when the
  expression doesn't parse - skilj's `latest_occurrence_at_or_before`, which
  steps back once and then forward while the next occurrence is still at or
  before `instant`. So, like Rust's, nil when no occurrence lies strictly
  before `instant`, even if `instant` is one itself."
  [schedule ^Instant instant]
  (when-let [fields (parse schedule)]
    (when-let [back (previous-before fields instant)]
      (let [forward (search fields (utc-seconds instant) :down)]
        (if (and forward (.isAfter ^Instant forward back)) forward back)))))
