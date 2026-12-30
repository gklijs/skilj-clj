(ns skilj.filters-test
  (:require [clojure.string :as str]
            [clojure.test :refer [deftest is testing]]
            [skilj.fields :as fields]
            [skilj.filters :as f]
            [skilj.json :as json]))

(def ^:private schema
  (json/write-str {"type" "object"
                   "properties" {"name" {"type" "string"} "n" {"type" "integer"} "ok" {"type" "boolean"}
                                 "at" {"type" "string" "format" "date-time"} "day" {"type" "string" "format" "date"}
                                 "where" {"type" "string" "format" "geo-point"} "hue" {"type" "string" "format" "color"}
                                 "ip" {"type" "string" "format" "ip"} "labels" {"type" "array" "items" {"type" "string"}}
                                 "address" {"$ref" "#/definitions/Address"}}
                   "definitions" {"Address" {"type" "object" "properties" {"country" {"type" "string"}}}}}))

(defn- filter-of [field op value] {:field field :operator (f/operators op) :value value})

(deftest operators-follow-the-field-schema
  (is (f/valid? schema []))
  (is (f/valid? schema [(filter-of "name" "is_like" "a%") (filter-of "n" "greater_than" "1")
                        (filter-of "address.country" "equals" "NL") (filter-of "labels" "contains" "x")
                        (filter-of "at" "less_than" "2026-01-01T00:00:00Z") (filter-of "where" "near" "1,2,3")
                        (filter-of "hue" "similar_color" "#000000,10") (filter-of "ip" "in_subnet" "10.0.0.0/8")
                        (filter-of "ok" "in" "true")]))
  (testing "refused"
    (is (not (f/valid? schema [(filter-of "name" "greater_than" "a")])))
    (is (not (f/valid? schema [(filter-of "n" "contains" "1")])))
    (is (not (f/valid? schema [(filter-of "address" "equals" "x")])))
    (is (not (f/valid? schema [(filter-of "nope" "equals" "x")])))
    (is (not (f/valid? schema [(filter-of "labels" "equals" "x")])))
    (is (not (f/valid? schema (repeat 33 (filter-of "name" "equals" "a")))))
    (is (not (f/valid? schema [(filter-of "name" "is_like" (apply str (repeat 1025 "a")))])))))

(deftest filters-match-as-skilj-matches-them
  (let [payload (json/write-str {"name" "Ada Lovelace" "n" 7 "ok" true "at" "2026-03-01T10:00:00+01:00"
                                 "day" "2026-03-01" "where" "52.37,4.89" "hue" "#ff0000" "ip" "10.1.2.3"
                                 "labels" ["a" "b"] "address" {"country" "NL"}})
        m? (fn [& fs] (f/matches? payload fs))]
    (is (m? (filter-of "name" "is_like" "Ada%")))
    (is (m? (filter-of "name" "is_like" "_da Love_ace")))
    (is (not (m? (filter-of "name" "is_like" "Ada"))))
    (is (m? (filter-of "name" "contains" "Love")))
    (is (m? (filter-of "n" "greater_than" "6.5") (filter-of "n" "less_than" "8") (filter-of "n" "equals" "7.0")))
    (is (not (m? (filter-of "n" "equals" " 7"))) "Rust's parse doesn't trim")
    (is (m? (filter-of "n" "in" "1,7")))
    (is (m? (filter-of "ok" "equals" "true") (filter-of "ok" "in" "false,true")))
    (is (m? (filter-of "at" "less_than" "2026-03-01T09:30:00Z")))
    (is (m? (filter-of "day" "greater_than" "2026-02-28")))
    (is (m? (filter-of "where" "near" "52.36,4.90,2000")))
    (is (not (m? (filter-of "where" "near" "51.0,4.90,2000"))))
    (is (m? (filter-of "hue" "similar_color" "#fe0101,5")))
    (is (m? (filter-of "ip" "in_subnet" "10.0.0.0/8")))
    (is (not (m? (filter-of "ip" "in_subnet" "10.2.0.0/16"))))
    (is (m? (filter-of "labels" "contains" "b")))
    (is (m? (filter-of "address.country" "equals" "NL")))
    (is (not (m? (filter-of "missing" "equals" "x"))))))

(defn- ref-chain-defs [hops leaf]
  (into {(str "D" (dec hops)) leaf}
        (for [i (range (dec hops))]
          [(str "D" i) {"$ref" (str "#/definitions/D" (inc i))}])))

(defn- chain-schema [hops leaf]
  (let [defs (assoc (ref-chain-defs hops leaf)
                    "Box" {"type" "object"
                           "properties" {"x" {"$ref" "#/definitions/D0"}}})]
    {"type" "object"
     "properties" {"id" {"type" "string"}
                   "x" {"$ref" "#/definitions/D0"}
                   "box" {"$ref" "#/definitions/Box"}}
     "definitions" defs}))

(defn- all-validators-accept? [parsed field expected-kind filter-op]
  (let [text (json/write-str parsed)]
    (and (= expected-kind (fields/field-kind parsed field))
         (fields/valid-tag-mappings? parsed [{:key "k" :field field}])
         (fields/valid-private-fields? parsed [{:field field :kind "own"}])
         (fields/valid-private-fields? parsed [{:field "id" :kind "addressed" :addressee-field field}])
         (if (= {:scalar "string"} expected-kind)
           (fields/valid-sensitive-fields? parsed [{:field field :subject-field "id"}])
           true)
         (boolean (f/valid? text [(filter-of field filter-op "v")])))))

(defn- all-validators-reject? [parsed field filter-op]
  (let [text (json/write-str parsed)]
    (and (nil? (fields/field-kind parsed field))
         (not (fields/valid-tag-mappings? parsed [{:key "k" :field field}]))
         (not (fields/valid-private-fields? parsed [{:field field :kind "own"}]))
         (not (fields/valid-private-fields? parsed [{:field "id" :kind "addressed" :addressee-field field}]))
         (not (fields/valid-sensitive-fields? parsed [{:field field :subject-field "id"}]))
         (not (f/valid? text [(filter-of field filter-op "v")])))))

(deftest ref-depth-cycles-and-prefix-matching
  (testing "7-hop leaf chains are accepted for scalar, array-of-scalar, and dotted paths"
    (let [scalar-7 (chain-schema 7 {"type" "string"})
          list-7 (chain-schema 7 {"type" "array" "items" {"type" "string"}})
          date-7 (chain-schema 7 {"type" "string" "format" "date-time"})]
      (is (= {:scalar "string"}
             (fields/classify (get-in scalar-7 ["properties" "x"]) (get scalar-7 "definitions"))))
      (is (= :list
             (fields/classify (get-in list-7 ["properties" "x"]) (get list-7 "definitions"))))
      (is (all-validators-accept? scalar-7 "x" {:scalar "string"} "equals"))
      (is (all-validators-accept? scalar-7 "box.x" {:scalar "string"} "equals"))
      (is (all-validators-accept? list-7 "x" :list "contains"))
      (is (all-validators-accept? list-7 "box.x" :list "contains"))
      (is (f/valid? (json/write-str date-7) [(filter-of "x" "greater_than" "2026-01-01T00:00:00Z")]))
      (is (f/valid? (json/write-str date-7) [(filter-of "box.x" "greater_than" "2026-01-01T00:00:00Z")]))))

  (testing "8-hop leaf chains are rejected without StackOverflowError"
    (let [scalar-8 (chain-schema 8 {"type" "string"})
          list-8 (chain-schema 8 {"type" "array" "items" {"type" "string"}})]
      (is (nil? (fields/classify (get-in scalar-8 ["properties" "x"]) (get scalar-8 "definitions"))))
      (is (nil? (fields/classify (get-in list-8 ["properties" "x"]) (get list-8 "definitions"))))
      (is (all-validators-reject? scalar-8 "x" "equals"))
      (is (all-validators-reject? scalar-8 "box.x" "equals"))
      (is (all-validators-reject? list-8 "x" "contains"))
      (is (all-validators-reject? list-8 "box.x" "contains"))))

  (testing "direct and indirect $ref cycles are rejected without StackOverflowError"
    (let [direct {"type" "object"
                  "properties" {"id" {"type" "string"}
                                "x" {"$ref" "#/definitions/A"}
                                "box" {"$ref" "#/definitions/Box"}}
                  "definitions" {"A" {"$ref" "#/definitions/A"}
                                 "Box" {"type" "object"
                                        "properties" {"x" {"$ref" "#/definitions/A"}}}}}
          indirect {"type" "object"
                    "properties" {"id" {"type" "string"}
                                  "x" {"$ref" "#/definitions/A"}
                                  "box" {"$ref" "#/definitions/Box"}}
                    "definitions" {"A" {"$ref" "#/definitions/B"}
                                   "B" {"$ref" "#/definitions/A"}
                                   "Box" {"type" "object"
                                          "properties" {"x" {"$ref" "#/definitions/A"}}}}}]
      (is (nil? (fields/classify {"$ref" "#/definitions/A"} (get direct "definitions"))))
      (is (all-validators-reject? direct "x" "equals"))
      (is (all-validators-reject? direct "box.x" "equals"))
      (is (nil? (fields/classify {"$ref" "#/definitions/A"} (get indirect "definitions"))))
      (is (all-validators-reject? indirect "x" "equals"))
      (is (all-validators-reject? indirect "box.x" "equals"))))

  (testing "multi-hop outer alias is rejected to match Rust resolve_field"
    (let [multi-outer {"type" "object"
                       "properties" {"id" {"type" "string"}
                                     "alias" {"$ref" "#/definitions/Alias"}}
                       "definitions" {"Alias" {"$ref" "#/definitions/Box"}
                                      "Box" {"type" "object"
                                             "properties" {"x" {"type" "string"}}}}}]
      (is (all-validators-reject? multi-outer "alias.x" "equals"))))

  (testing "RFC 6901 ~1 and ~0 unescaping works for '#/definitions/' top-level and dotted refs"
    (let [escaped {"type" "object"
                   "properties" {"id" {"type" "string"}
                                 "slash" {"$ref" "#/definitions/A~1B"}
                                 "tilde" {"$ref" "#/definitions/A~0B"}
                                 "order" {"$ref" "#/definitions/~01"}
                                 "box" {"$ref" "#/definitions/Box~1One"}
                                 "tbox" {"$ref" "#/definitions/Box~01"}}
                   "definitions" {"A/B" {"type" "string"}
                                  "A~B" {"type" "string"}
                                  "~1" {"type" "string"}
                                  "Box/One" {"type" "object"
                                             "properties" {"x" {"$ref" "#/definitions/A~0B"}}}
                                  "Box~1" {"type" "object"
                                           "properties" {"y" {"$ref" "#/definitions/~01"}}}}}
          wrong-order {"type" "object"
                       "properties" {"id" {"type" "string"}
                                     "order" {"$ref" "#/definitions/~01"}}
                       "definitions" {"/" {"type" "string"}}}]
      (is (all-validators-accept? escaped "slash" {:scalar "string"} "equals"))
      (is (all-validators-accept? escaped "tilde" {:scalar "string"} "equals"))
      (is (all-validators-accept? escaped "order" {:scalar "string"} "equals"))
      (is (all-validators-accept? escaped "box.x" {:scalar "string"} "equals"))
      (is (all-validators-accept? escaped "tbox.y" {:scalar "string"} "equals"))
      (is (all-validators-reject? wrong-order "order" "equals"))))

  (testing "non-'#/definitions/' prefixes, multi-segment refs, empty names, and bad $ref with type are rejected"
    (let [defs {"Str" {"type" "string"}
                "extra" {"type" "string"}
                "" {"type" "string"}
                "Box" {"type" "object" "properties" {"x" {"type" "string"}}}}
          outer-defs {"Box" {"type" "object" "properties" {"x" {"type" "string"}}}
                      "extra" {"type" "object" "properties" {"x" {"type" "string"}}}
                      "" {"type" "object" "properties" {"x" {"type" "string"}}}}]
      (doseq [bad-ref ["#/$defs/Str"
                       "https://example.com/definitions/Str"
                       "other.json#/definitions/Str"
                       "#/definitions/Str/extra"
                       "#/definitions/"
                       "#/other/Str"]]
        (let [top-schema {"type" "object"
                          "properties" {"id" {"type" "string"}
                                        "x" {"$ref" bad-ref}}
                          "definitions" defs}
              typed-schema {"type" "object"
                            "properties" {"id" {"type" "string"}
                                          "x" {"$ref" bad-ref "type" "string"}}
                            "definitions" defs}
              dotted-schema {"type" "object"
                             "properties" {"id" {"type" "string"}
                                           "box" {"$ref" "#/definitions/Box"}}
                             "definitions" (assoc defs "Box" {"type" "object"
                                                              "properties" {"x" {"$ref" bad-ref "type" "string"}}})}
              outer-bad-ref (str/replace bad-ref "Str" "Box")
              outer-bad-schema {"type" "object"
                                "properties" {"id" {"type" "string"}
                                              "box" {"$ref" outer-bad-ref}}
                                "definitions" outer-defs}]
          (is (all-validators-reject? top-schema "x" "equals") bad-ref)
          (is (all-validators-reject? typed-schema "x" "equals") (str bad-ref " with type"))
          (is (all-validators-reject? dotted-schema "box.x" "equals") (str bad-ref " dotted"))
          (is (all-validators-reject? outer-bad-schema "box.x" "equals") (str outer-bad-ref " outer dotted"))))
      (let [non-str-ref {"type" "object"
                         "properties" {"id" {"type" "string"}
                                       "x" {"$ref" 123 "type" "string"}
                                       "box" {"$ref" "#/definitions/Box"}}
                         "definitions" (assoc defs "Box" {"type" "object"
                                                          "properties" {"x" {"$ref" 123 "type" "string"}}})}
            non-map-defs {"type" "object"
                          "properties" {"id" {"type" "string"}
                                        "x" {"$ref" "#/definitions/Str"}
                                        "box" {"$ref" "#/definitions/Box"}}
                          "definitions" ["not-a-map"]}
            non-map-def-entry {"type" "object"
                               "properties" {"id" {"type" "string"}
                                             "x" {"$ref" "#/definitions/Bad"}}
                               "definitions" {"Bad" "not-a-map"}}]
        (is (all-validators-reject? non-str-ref "x" "equals"))
        (is (all-validators-reject? non-str-ref "box.x" "equals"))
        (is (all-validators-reject? non-map-defs "x" "equals"))
        (is (all-validators-reject? non-map-defs "box.x" "equals"))
        (is (all-validators-reject? non-map-def-entry "x" "equals"))))))

(defn- run-like-timed [label pattern text expected]
  (let [filters [(filter-of "name" "is_like" pattern)]
        payload (json/write-str {"name" text})
        result (atom ::incomplete)
        ^Thread t (Thread.
                   ^Runnable
                   (fn []
                     (let [start (System/nanoTime)
                           outcome (try
                                     {:ok? true :value (boolean (f/matches? payload filters))}
                                     (catch Throwable ex
                                       {:ok? false :error ex}))
                           elapsed-ms (/ (- (System/nanoTime) start) 1e6)]
                       (reset! result (assoc outcome :elapsed-ms elapsed-ms)))))]
    (is (f/valid? schema filters) (str label " pattern must be valid"))
    (.setDaemon t true)
    (.start t)
    (.join t 1500)
    (let [finished? (not (.isAlive t))
          outcome @result]
      (is finished? (str label " did not finish within 1500 ms"))
      (when finished?
        (is (:ok? outcome) (str label " threw " (:error outcome)))
        (when (:ok? outcome)
          (is (= expected (:value outcome)) (str label " result"))
          (is (< (:elapsed-ms outcome) 500.0)
              (str label " took " (:elapsed-ms outcome) " ms")))))))

(deftest like-avoids-catastrophic-backtracking
  (let [warm-payload (json/write-str {"name" (apply str (repeat 250 "a"))})
        warm-filters [(filter-of "name" "is_like" (str "%" (apply str (repeat 198 "a")) "%"))]]
    (is (every? true? (repeatedly 50 #(f/matches? warm-payload warm-filters)))
        "non-pathological multi-word warmup"))
  (let [pat-511-b (str (apply str (repeat 511 "%a")) "%b")
        pat-511-lit-b (str (apply str (repeat 511 "%a")) "b")
        pat-512-a (apply str (repeat 512 "%a"))
        a4095 (apply str (repeat 4095 "a"))
        a4096 (apply str (repeat 4096 "a"))]
    (run-like-timed "511 %a + %b (1024 cp) vs 4095 a + c" pat-511-b (str a4095 "c") false)
    (run-like-timed "511 %a + %b (1024 cp) vs 4095 a + b" pat-511-b (str a4095 "b") true)
    (run-like-timed "512 %a (1024 cp) vs 4095 a + b" pat-512-a (str a4095 "b") false)
    (run-like-timed "511 %a + b (1023 cp) vs 4096 a" pat-511-lit-b a4096 false)))

(deftest like-matches-unicode-boundaries-and-literals
  (let [like? (fn [text pattern]
                (f/matches? (json/write-str {"name" text})
                            [(filter-of "name" "is_like" pattern)]))]
    (testing "exact, len-1, and len+1 matches across 64-bit word boundaries"
      (doseq [n [0 1 63 64 65 127 128 129 1024]]
        (let [lit (apply str (repeat n "a"))
              wild (apply str (repeat n "_"))]
          (is (like? lit lit) (str "literal len " n))
          (is (not (like? (apply str (repeat (inc n) "a")) lit)) (str "literal len+1 " n))
          (is (like? lit wild) (str "wildcard len " n))
          (is (not (like? (apply str (repeat (inc n) "a")) wild)) (str "wildcard len+1 " n))
          (when (pos? n)
            (let [shorter (apply str (repeat (dec n) "a"))]
              (is (not (like? shorter lit)) (str "literal len-1 " n))
              (is (not (like? (str shorter "b") lit)) (str "literal tail mismatch " n))
              (is (not (like? (str "b" shorter) lit)) (str "literal head mismatch " n))
              (is (not (like? shorter wild)) (str "wildcard len-1 " n)))))))

    (testing "% carry propagation across 64-bit word boundaries"
      (doseq [idx [0 62 63 64 126 127 128]]
        (let [prefix (apply str (repeat idx "a"))
              mid-pat (str prefix "%b")
              end-pat (str prefix "%")]
          (is (like? (str prefix "b") mid-pat) (str "% at " idx " matches empty"))
          (is (like? (str prefix "x" "b") mid-pat) (str "% at " idx " matches one"))
          (is (like? (str prefix "x\n😀y" "b") mid-pat) (str "% at " idx " matches many"))
          (is (not (like? (str prefix "x" "c") mid-pat)) (str "% at " idx " wrong suffix"))
          (is (like? prefix end-pat) (str "trailing % at " idx " empty"))
          (is (like? (str prefix "xyz\n😀") end-pat) (str "trailing % at " idx " many"))
          (when (pos? idx)
            (let [shorter (apply str (repeat (dec idx) "a"))]
              (is (not (like? (str shorter "b") mid-pat)) (str "% at " idx " short prefix"))
              (is (not (like? (str shorter "x" "b") mid-pat)) (str "% at " idx " wrong prefix"))
              (is (not (like? shorter end-pat)) (str "trailing % at " idx " short prefix"))))))
      (doseq [idx [62 63 126 127]]
        (let [prefix (apply str (repeat idx "a"))
              pat (str prefix "%_b")]
          (is (like? (str prefix "xb") pat) (str "%_b at " idx " one"))
          (is (like? (str prefix "yy😀b") pat) (str "%_b at " idx " many"))
          (is (not (like? (str prefix "b") pat)) (str "%_b at " idx " missing _"))))
      (let [p62 (apply str (repeat 62 "a"))]
        (is (like? (str p62 "b") (str p62 "%%b")))
        (is (like? (str p62 "xb") (str p62 "%%b")))
        (is (not (like? (str p62 "xc") (str p62 "%%b")))))
      (let [a1023 (apply str (repeat 1023 "a"))]
        (is (like? a1023 (str a1023 "%")))
        (is (like? (str a1023 "xy") (str a1023 "%")))
        (is (not (like? (apply str (repeat 1022 "a")) (str a1023 "%"))))
        (is (like? a1023 (str "%" a1023)))
        (is (like? (str "xy" a1023) (str "%" a1023)))
        (is (not (like? (apply str (repeat 1022 "a")) (str "%" a1023))))))

    (testing "consecutive % collapsing and wildcard-only patterns"
      (doseq [pat ["%" "%%" "%%%"]]
        (is (like? "" pat) pat)
        (is (like? "a" pat) pat)
        (is (like? "\n" pat) pat)
        (is (like? "😀" pat) pat)
        (is (like? "a\nb😀" pat) pat))
      (doseq [pat ["a%%%b" "a%%%%b"]]
        (is (like? "ab" pat) pat)
        (is (like? "axb" pat) pat)
        (is (like? "a\n😀b" pat) pat)
        (is (not (like? "a" pat)) pat)
        (is (not (like? "b" pat)) pat)
        (is (not (like? "xab" pat)) pat)
        (is (not (like? "abx" pat)) pat))
      (is (like? "a" "%%%a%%%"))
      (is (like? "xxayy" "%%%a%%%"))
      (is (like? "\n😀a\n😀" "%%%a%%%"))
      (is (not (like? "" "%%%a%%%")))
      (is (not (like? "bbb" "%%%a%%%")))
      (is (like? "a" "_"))
      (is (not (like? "" "_")))
      (is (not (like? "ab" "_")))
      (is (like? "abc" "___"))
      (is (like? "a\n😀" "___"))
      (is (like? "😀😀😀" "___"))
      (is (not (like? "ab" "___")))
      (is (not (like? "abcd" "___")))
      (is (not (like? "😀😀" "___")))
      (is (not (like? "😀😀😀😀" "___"))))

    (testing "_ and literals handle newlines and supplementary-plane code points"
      (is (like? "\n" "_"))
      (is (like? "😀" "_"))
      (is (not (like? "😀" "__")))
      (is (not (like? "\r\n" "_")))
      (is (like? "\r\n" "__"))
      (is (like? "😀a" "__"))
      (is (not (like? "😀a" "___")))
      (is (like? "a\nb" "a_b"))
      (is (like? "a😀b" "a_b"))
      (is (not (like? "ab" "a_b")))
      (is (not (like? "a😀xb" "a_b")))
      (is (like? "a😀b" "a😀b"))
      (is (not (like? "a😀c" "a😀b")))
      (is (not (like? "a?b" "a😀b")))
      (is (not (like? "a😀" "a😀b")))
      (is (not (like? "a😀bc" "a😀b")))
      (is (not (like? "a😂b" "a😀b")))
      (is (like? "😀" "%😀"))
      (is (like? "a😀" "%😀"))
      (is (like? "😂😂😀" "%😀"))
      (is (not (like? "😂" "%😀")))
      (is (not (like? "😀a" "%😀")))
      (let [a63 (apply str (repeat 63 "a"))
            b63 (apply str (repeat 63 "b"))
            smiles-1024 (apply str (repeat 1024 "😀"))]
        (is (like? (str a63 "😀" b63) (str a63 "😀" b63)))
        (is (not (like? (str a63 "😂" b63) (str a63 "😀" b63))))
        (is (not (like? (str a63 "??" b63) (str a63 "😀" b63))))
        (is (like? (str a63 "😀" b63) (str a63 "_" b63)))
        (is (not (like? (str a63 "😀" b63) (str a63 "__" b63))))
        (is (like? smiles-1024 smiles-1024))
        (is (not (like? (apply str (repeat 1023 "😀")) smiles-1024)))))

    (testing "regex metacharacters match literally without backslash escaping"
      (let [meta ".+*?^$()[]{}|\\"]
        (is (like? meta meta))
        (is (not (like? "a+*?^$()[]{}|\\" meta))))
      (is (like? "\\" "\\%"))
      (is (like? "\\xyz" "\\%"))
      (is (not (like? "%" "\\%")))
      (is (like? "\\a" "\\_"))
      (is (like? "\\😀" "\\_"))
      (is (like? "\\_" "\\_"))
      (is (not (like? "_" "\\_")))
      (is (not (like? "\\ab" "\\_")))
      (doseq [[pat good bad] [["." "." "a"]
                              ["*" "*" ""]
                              ["+" "+" "a"]
                              ["?" "?" ""]
                              ["^" "^" ""]
                              ["$" "$" ""]
                              ["[a]" "[a]" "a"]
                              ["(a)" "(a)" "a"]
                              ["a{1,2}" "a{1,2}" "a"]
                              ["a|b" "a|b" "a"]]]
        (is (like? good pat) (str "literal " pat))
        (is (not (like? bad pat)) (str "non-regex " pat))))

    (testing "case sensitivity and full-string anchoring"
      (is (like? "Ada" "Ada"))
      (is (not (like? "ada" "Ada")))
      (is (not (like? "ADA" "Ada")))
      (is (like? "ab" "a%"))
      (is (not (like? "Ab" "a%")))
      (is (like? "ba" "%a"))
      (is (not (like? "bA" "%a")))
      (is (like? "a" "a"))
      (is (not (like? "ab" "a")))
      (is (not (like? "ba" "a")))
      (is (not (like? "" "a")))
      (is (like? "ab" "ab"))
      (is (not (like? "a" "ab")))
      (is (not (like? "b" "ab")))
      (is (not (like? "xab" "ab")))
      (is (not (like? "abx" "ab")))
      (is (like? "a\nb" "a\nb"))
      (is (not (like? "a\nb\n" "a\nb")))
      (is (not (like? "\na\nb" "a\nb"))))

    (testing "valid? counts is_like pattern length in Unicode code points"
      (is (f/valid? schema [(filter-of "name" "is_like" (apply str (repeat 1024 "😀")))]))
      (is (not (f/valid? schema [(filter-of "name" "is_like" (apply str (repeat 1025 "😀")))]))))))
