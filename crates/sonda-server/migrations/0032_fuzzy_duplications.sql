-- Opt-in fuzzy near-duplicate warnings (ADR-0043), as the scan reported them:
-- null when the upload carried none (fuzzy detection disabled, or an older
-- CLI), otherwise an array of normalized warning entries. Entries are small
-- and only read with their analysis, so they stay in one column rather than
-- a child table; the bound matches the ingest cap.
ALTER TABLE analyses ADD COLUMN fuzzy_duplications jsonb;
ALTER TABLE analyses ADD CONSTRAINT analyses_fuzzy_duplications_shape
    CHECK (fuzzy_duplications IS NULL OR (
        jsonb_typeof(fuzzy_duplications) = 'array'
        AND jsonb_array_length(
            CASE WHEN jsonb_typeof(fuzzy_duplications) = 'array'
                 THEN fuzzy_duplications ELSE '[]'::jsonb END
        ) <= 10000
    ));
