    -- PostgreSQL 19 and later (DO_SELECT_MAJOR): one statement adds the tags
    -- the dictionary lacks and resolves every incoming tag's id, through
    -- the dictionary's unique index only (docs/architecture.md §268). It
    -- expands the statement's tags once and joins them to the resolved ids
    -- (docs/architecture.md §270).
    CREATE OR REPLACE FUNCTION @SCHEMA@.index_event_tags() RETURNS trigger
    LANGUAGE plpgsql AS $index$
    BEGIN
        -- PostgreSQL 19: one statement adds the tags the dictionary lacks and
        -- returns the id of every incoming tag, inserted, found, or inserted
        -- by a concurrent transaction this one waited for (ON CONFLICT DO SELECT).
        -- tags expanded once (#258): inlined, `incoming` would be joined per
        -- event again, reading every distinct tag of the statement for each.
        WITH incoming AS MATERIALIZED (
            SELECT t->>'key' AS k, t->>'value' AS v, n.event_type_name, n.sequence
            FROM new_events n, jsonb_array_elements(n.tags) t
        ), resolved AS (
            INSERT INTO @SCHEMA@.event_tag_values(tag_key, tag_value)
                SELECT DISTINCT k, v FROM incoming
                ORDER BY 1, 2 NULLS FIRST
                ON CONFLICT (tag_key, tag_value) DO SELECT
                RETURNING id, tag_key AS k, tag_value AS v
        )
        INSERT INTO @SCHEMA@.event_tag_refs
            SELECT r.id, i.event_type_name, i.sequence
            FROM incoming i
            JOIN resolved r ON r.k = i.k AND coalesce(r.v, '') = coalesce(i.v, '')
                AND (r.v IS NULL) = (i.v IS NULL);
        RETURN NULL;
    END $index$;
