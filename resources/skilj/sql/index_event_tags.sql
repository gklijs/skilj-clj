    -- The first statement adds the tags the dictionary doesn't have yet. It
    -- looks each one up with a scalar sub-select, which PostgreSQL answers
    -- with an index probe. As an EXISTS test the planner could, and for
    -- any dictionary of up to some tens of thousands of tags did, answer it
    -- by hashing the whole dictionary: one sequential scan of
    -- event_tag_values for every inserted event (docs/architecture.md §245).
    -- The second resolves each distinct tag's id once and joins the
    -- statement's tags, expanded once, to them: joined per event, the
    -- distinct tags were read again for every event of the statement, which
    -- made one INSERT of many events quadratic (docs/architecture.md §270).
    CREATE OR REPLACE FUNCTION @SCHEMA@.index_event_tags() RETURNS trigger
    LANGUAGE plpgsql AS $index$
    BEGIN
        INSERT INTO @SCHEMA@.event_tag_values(tag_key, tag_value)
            SELECT k, v FROM (
                SELECT DISTINCT t->>'key' k, t->>'value' v
                FROM new_events n, jsonb_array_elements(n.tags) t
            ) incoming
            WHERE CASE WHEN v IS NULL THEN (
                SELECT d.id FROM @SCHEMA@.event_tag_values d WHERE d.tag_key=k AND d.tag_value IS NULL
            ) ELSE (
                SELECT d.id FROM @SCHEMA@.event_tag_values d WHERE d.tag_key=k AND d.tag_value=v
            ) END IS NULL
            ORDER BY k, v NULLS FIRST
            ON CONFLICT (tag_key, tag_value) DO NOTHING;
        -- A separate statement obtains a fresh READ COMMITTED snapshot
        -- after a concurrent dictionary insertion won ON CONFLICT.
        -- tags expanded once (#258): inlined, `incoming` would be joined per
        -- event again, reading every distinct tag of the statement for each.
        INSERT INTO @SCHEMA@.event_tag_refs
            WITH incoming AS MATERIALIZED (
                SELECT t->>'key' AS k, t->>'value' AS v, n.event_type_name, n.sequence
                FROM new_events n, jsonb_array_elements(n.tags) t
            ), resolved AS MATERIALIZED (
                SELECT k, v, CASE WHEN v IS NULL THEN (
                    SELECT id FROM @SCHEMA@.event_tag_values d WHERE d.tag_key=k AND d.tag_value IS NULL
                ) ELSE (
                    SELECT id FROM @SCHEMA@.event_tag_values d WHERE d.tag_key=k AND d.tag_value=v
                ) END AS id FROM (SELECT DISTINCT k, v FROM incoming) tags
            )
            SELECT r.id, i.event_type_name, i.sequence
            FROM incoming i
            JOIN resolved r ON r.k = i.k AND coalesce(r.v, '') = coalesce(i.v, '')
                AND (r.v IS NULL) = (i.v IS NULL);
        RETURN NULL;
    END $index$;
