(ns interop.courses
  "The courses bounded context of skilj's Rust demo (skilj-demo/src/courses.rs),
  for test/interop/mcp_conformance.clj: the same tags, consistency queries,
  decisions and projections. The schemas are passed in, read from what the
  demo registered (`stored-schemas`), so declaring the context on its database
  changes nothing."
  (:require [skilj.core :as skilj]
            [skilj.db :as db]))

(def max-active-courses-per-student 3)

(def ^:private course-tag [{:key "course" :field "course_id"}])
(def ^:private student-and-course-tags [{:key "student" :field "student_id"} {:key "course" :field "course_id"}])

(defn- course-capacity [events course-id]
  (some (fn [{:keys [event-type payload]}]
          (when (and (= "CourseOpened" event-type) (= course-id (:course_id payload))) (:capacity payload)))
        events))

(defn- active
  "Who is active, in order of enrolment: the students of a course (`:student_id`
  of the events whose `:course_id` is `id`), or the courses of a student."
  [events match-key id value-key]
  (reduce (fn [active {:keys [event-type payload]}]
            (cond
              (not= id (get payload match-key)) active
              (= "StudentEnrolled" event-type) (conj active (get payload value-key))
              (= "StudentUnenrolled" event-type) (filterv #(not= % (get payload value-key)) active)
              :else active))
          [] events))

(defn stored-schemas
  "The schemas the bounded context `context` stores, by type or projection name."
  [ds context]
  (let [s (db/schema-ident context)]
    (into {} (map (juxt :name :schema))
          (db/query ds [(str "SELECT name, schema FROM " s ".event_types UNION ALL SELECT name, schema FROM " s
                             ".command_types UNION ALL SELECT name, schema FROM " s ".projections")]))))

(defn context
  "The context, each type and projection with the schema `schema-of` gives its
  name."
  [schema-of]
  {:event-types
   [{:name "CourseOpened" :schema (schema-of "CourseOpened") :tag-mappings course-tag}
    {:name "StudentEnrolled" :schema (schema-of "StudentEnrolled") :tag-mappings student-and-course-tags}
    {:name "StudentUnenrolled" :schema (schema-of "StudentUnenrolled") :tag-mappings student-and-course-tags}]
   :command-types
   [{:name "OpenCourse" :schema (schema-of "OpenCourse") :tag-mappings course-tag :rest-trigger-allowed true
     :consistency-query [{:event-types ["CourseOpened"] :tag-mappings course-tag :latest 1}]
     :decide (fn [{:keys [course_id capacity]} events _]
               (cond
                 (<= capacity 0) (skilj/reject "invalid_capacity" "capacity must be positive")
                 (course-capacity events course_id) (skilj/reject "course_already_open"
                                                                  (str "course " course_id " is already open"))
                 :else (skilj/accept (skilj/event "CourseOpened" {:course_id course_id :capacity capacity}))))}
    {:name "EnrollStudentInCourse" :schema (schema-of "EnrollStudentInCourse") :tag-mappings student-and-course-tags
     :rest-trigger-allowed true
     :decide (fn [{:keys [student_id course_id]} events _]
               (let [capacity (course-capacity events course_id)
                     roster (active events :course_id course_id :student_id)
                     schedule (active events :student_id student_id :course_id)]
                 (cond
                   (nil? capacity) (skilj/reject "course_not_found" (str "course " course_id " has not been opened"))
                   (some #{student_id} roster)
                   (skilj/reject "already_enrolled" (str "student " student_id " is already enrolled in course " course_id))
                   (>= (count roster) capacity) (skilj/reject "course_full" (str "course " course_id " is full"))
                   (>= (count schedule) max-active-courses-per-student)
                   (skilj/reject "student_course_limit_reached"
                                 (str "student " student_id " is already enrolled in " (count schedule)
                                      " courses (limit " max-active-courses-per-student ")"))
                   :else (skilj/accept (skilj/event "StudentEnrolled" {:student_id student_id :course_id course_id})))))}
    {:name "DropCourse" :schema (schema-of "DropCourse") :tag-mappings student-and-course-tags
     :rest-trigger-allowed true
     :decide (fn [{:keys [student_id course_id]} events _]
               (if (some #{student_id} (active events :course_id course_id :student_id))
                 (skilj/accept (skilj/event "StudentUnenrolled" {:student_id student_id :course_id course_id}))
                 (skilj/reject "not_enrolled" (str "student " student_id " is not enrolled in course " course_id))))}]
   :projections
   [{:name "CourseRoster" :sync true :schema (schema-of "CourseRoster")
     :consumes #{"CourseOpened" "StudentEnrolled" "StudentUnenrolled"}
     :initial {:capacity nil :enrolled_student_ids []}
     :keys (fn [e] [(-> e :payload :course_id)])
     :project (fn [state {:keys [event-type payload]}]
                (case event-type
                  "CourseOpened" (assoc state :capacity (:capacity payload))
                  "StudentEnrolled" (update state :enrolled_student_ids conj (:student_id payload))
                  "StudentUnenrolled" (update state :enrolled_student_ids
                                              (fn [ids] (filterv #(not= % (:student_id payload)) ids)))))}
    {:name "StudentSchedule" :sync true :schema (schema-of "StudentSchedule")
     :consumes #{"StudentEnrolled" "StudentUnenrolled"}
     :initial {:course_ids []}
     :keys (fn [e] [(-> e :payload :student_id)])
     :project (fn [state {:keys [event-type payload]}]
                (case event-type
                  "StudentEnrolled" (update state :course_ids conj (:course_id payload))
                  "StudentUnenrolled" (update state :course_ids
                                              (fn [ids] (filterv #(not= % (:course_id payload)) ids)))))}]})
