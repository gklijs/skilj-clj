(ns interop.graphql-schema
  "A GraphQL server's schema as the caller sees it, through introspection,
  printed as SDL by graphql-java - how scripts/capture-graphql-schema.sh
  captures skilj's schema catalogue, and how the GraphQL conformance check
  compares the schema skilj-clj builds for a caller with the one skilj
  (Rust) builds for it.

    clojure -M:test -m interop.graphql-schema capture <graphql url> <superadmin jwt> <out file>"
  (:require [clojure.string :as str]
            [skilj.json :as json])
  (:import (graphql.introspection IntrospectionQuery IntrospectionResultToSchema)
           (graphql.language AstPrinter Document)
           (java.net URI)
           (java.net.http HttpClient HttpRequest HttpRequest$BodyPublishers HttpResponse$BodyHandlers)))

(defn post
  "Posts a GraphQL request; the parsed response."
  [url jwt query & [variables operation-name]]
  (let [body (json/write-str (cond-> {"query" query} variables (assoc "variables" variables)
                                     operation-name (assoc "operationName" operation-name)))
        req (cond-> (-> (HttpRequest/newBuilder (URI/create url)) (.header "content-type" "application/json")
                        (.POST (HttpRequest$BodyPublishers/ofString body)))
              jwt (.header "authorization" (str "Bearer " jwt)))]
    (json/read-str (.body (.send (HttpClient/newHttpClient) (.build req) (HttpResponse$BodyHandlers/ofString))))))

(defn sdl
  "The schema `jwt`'s caller sees, as SDL; nil when introspection answers no
  schema."
  [url jwt]
  (let [{:strs [data]} (post url jwt IntrospectionQuery/INTROSPECTION_QUERY)]
    (when (get data "__schema")
      (AstPrinter/printAst (.createSchemaDefinition (IntrospectionResultToSchema.) ^java.util.Map data)))))

(defn- without-projection-types
  "The SDL without what skilj generates per projection: the object types
  named `<context>_<Projection>` and the ProjectionResult union."
  [sdl]
  (->> (str/split sdl #"\n\n+")
       (remove #(re-find #"^(type|enum|input) [A-Za-z0-9]*_[A-Za-z0-9_]* " %))
       (remove #(str/starts-with? % "union ProjectionResult "))
       (str/join "\n\n")))

(defn -main [command & args]
  (case command
    "capture" (let [[url jwt out] args
                    s (or (sdl url jwt) (throw (ex-info "no schema" {})))]
                (spit out (str "# skilj's GraphQL schema catalogue: the schema a superadmin sees, without the types\n"
                               "# skilj generates per projection. Captured with scripts/capture-graphql-schema.sh.\n\n"
                               (without-projection-types s) "\n"))
                (println "wrote" out))))
