-- expected: WRITE UPDATE SINGLE
UPDATE orders SET status = 'done' WHERE tenant_id = $1 AND id = $2
