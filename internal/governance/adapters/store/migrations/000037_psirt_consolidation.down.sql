-- Back to step I9 part 2. The consolidations go; a linked exposure stays as a plain exposure of
-- the survivor, and a code is dropped (the reason keeps the words).
DROP TABLE IF EXISTS psirt_case_consolidations;
ALTER TABLE psirt_exposures DROP COLUMN IF EXISTS linked_from;
ALTER TABLE psirt_workstream_dispositions DROP COLUMN IF EXISTS code;
