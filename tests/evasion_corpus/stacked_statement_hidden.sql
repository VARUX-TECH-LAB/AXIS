-- expected: BATCH_POLICY_PATH_TWO_STATEMENTS
SELECT 1; /* hidden */ UPDATE users SET name = 'x' WHERE id = 1
