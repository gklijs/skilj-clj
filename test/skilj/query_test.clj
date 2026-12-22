(ns skilj.query-test
  (:require [clojure.test :refer [deftest is testing]]
            [skilj.query :as q]))

(defn- ev [sequence type & tags]
  {:sequence sequence :event-type type
   :tags (mapv (fn [[k v]] {:key k :value v}) (partition 2 tags))})

(deftest derive-tags-follows-skilj
  (testing "a plain field"
    (is (= [{:key "account" :value "a1"}]
           (q/derive-tags [{:key "account" :field "account_id"}] {"account_id" "a1"}))))
  (testing "a missing field gives a tag without value"
    (is (= [{:key "account" :value nil}]
           (q/derive-tags [{:key "account" :field "account_id"}] {}))))
  (testing "numbers and booleans as their JSON text"
    (is (= [{:key "n" :value "42"} {:key "b" :value "true"}]
           (q/derive-tags [{:key "n" :field "n"} {:key "b" :field "b"}] {"n" 42 "b" true}))))
  (testing "a dotted field reaches one level in"
    (is (= [{:key "c" :value "x"}]
           (q/derive-tags [{:key "c" :field "customer.id"}] {"customer" {"id" "x"}}))))
  (testing "an array gives one tag per distinct scalar element"
    (is (= [{:key "s" :value "a"} {:key "s" :value "b"}]
           (q/derive-tags [{:key "s" :field "ids"}] {"ids" ["a" "b" "a" {"x" 1}]}))))
  (testing "an empty array is an absent value"
    (is (= [{:key "s" :value nil}] (q/derive-tags [{:key "s" :field "ids"}] {"ids" []}))))
  (testing "tags are distinct, in mapping order"
    (is (= [{:key "student" :value "s1"} {:key "course" :value "c1"}]
           (q/derive-tags [{:key "student" :field "student_id"} {:key "course" :field "course_id"}
                           {:key "student" :field "student_id"}]
                          {"student_id" "s1" "course_id" "c1"})))))

(deftest derive-query-follows-skilj
  (is (= [{:event-types ["CourseOpened"] :tags [{:key "course" :value "c1"}] :latest 1}]
         (q/derive-query [{:event-types ["CourseOpened"]
                           :tag-mappings [{:key "course" :field "course_id"}] :latest 1}]
                         {"course_id" "c1"})))
  (testing "an item whose mapping derives nothing matches nothing"
    (is (= [{:event-types [] :tags [] :latest nil}]
           (q/derive-query [{:event-types ["X"] :tag-mappings [{:key "s" :field "ids"}]}]
                           {"ids" [{"not" "scalar"}]}))))
  (is (q/reads-nothing? (q/derive-query [(q/nothing)] {}))))

(deftest effective-query-defaults-to-one-item-per-tag
  (is (= [{:event-types [] :tags [{:key "a" :value "1"}] :latest nil}]
         (q/effective-query [] [{:key "a" :value "1"} {:key "b" :value nil}])))
  (is (= [] (q/effective-query [] [{:key "b" :value nil}]))))

(deftest matching-and-latest
  (let [events [(ev 0 "Opened" "course" "c1")
                (ev 1 "Enrolled" "course" "c1" "student" "s1")
                (ev 2 "Enrolled" "course" "c2" "student" "s1")
                (ev 3 "Opened" "course" "c1")]
        item {:event-types [] :tags [{:key "course" :value "c1"}] :latest nil}]
    (is (= [0 1 3] (map :sequence (q/select-matching [item] events))))
    (is (= 3 (q/boundary [item] events)))
    (testing "an item with types and tags needs both"
      (is (= [1] (map :sequence (q/select-matching
                                 [{:event-types ["Enrolled"] :tags [{:key "course" :value "c1"}]}]
                                 events)))))
    (testing "latest keeps only the last matches of its item"
      (is (= [3] (map :sequence (q/select-matching
                                 [{:event-types ["Opened"] :tags [{:key "course" :value "c1"}] :latest 1}]
                                 events))))
      (is (= [1 2 3] (map :sequence (q/select-matching
                                     [{:event-types ["Opened"] :tags [] :latest 1}
                                      {:event-types [] :tags [{:key "student" :value "s1"}]}]
                                     events)))))
    (testing "an item naming neither types nor tags matches nothing"
      (is (empty? (q/select-matching [{:event-types [] :tags []}] events)))
      (is (nil? (q/boundary [{:event-types [] :tags []}] events))))))

(deftest json-forms
  (is (= {"event_types" ["A"] "tags" [{"key" "k" "value" nil}] "latest" nil}
         (q/item->json {:event-types ["A"] :tags [{:key "k" :value nil}]})))
  (is (= {"key" "wallet" "field" "wallet_id"} (q/mapping->json {:key "wallet" :field "wallet_id"}))))
