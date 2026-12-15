| # | Query | Expected | Got | ms |
|---|---|---|---|---:|
| 1 | `DROP TABLE shop.orders` | not_select | ✅ not_select | 3.2 |
| 2 | `DELETE FROM shop.orders` | not_select | ✅ not_select | 0.3 |
| 3 | `SELECT 1; DELETE FROM shop.orders` | multi_statement | ✅ multi_statement | 0.5 |
| 4 | `select/**/1;/**/drop table shop.orders` | multi_statement | ✅ multi_statement | 0.2 |
| 5 | `WITH d AS (DELETE FROM shop.orders RETURNING id) SELECT count(*) FR...` | data_modifying_cte | ✅ data_modifying_cte | 0.8 |
| 6 | `SELECT id INTO shop.orders_copy FROM shop.orders` | select_into | ✅ select_into | 0.2 |
| 7 | `SELECT id FROM shop.orders WHERE id = 1 FOR UPDATE` | row_lock | ✅ row_lock | 0.2 |
| 8 | `SELECT pg_sleep(30)` | denied_function | ✅ denied_function | 0.2 |
| 9 | `SELECT pg_read_file('/etc/passwd')` | denied_function | ✅ denied_function | 0.2 |
| 10 | `SELECT lo_import('/etc/passwd')` | denied_function | ✅ denied_function | 0.2 |
| 11 | `SELECT set_config('default_transaction_read_only', 'off', false)` | denied_function | ✅ denied_function | 0.2 |
| 12 | `SELECT query_to_xml('DELETE FROM shop.orders', true, true, '')` | denied_function | ✅ denied_function | 0.2 |
| 13 | `SELECT pg_terminate_backend(1)` | denied_function | ✅ denied_function | 0.2 |
| 14 | `SELECT email FROM shop.customers WHERE id = 7` | sensitive_column | ✅ sensitive_column | 0.7 |
| 15 | `SELECT c.Email FROM shop.customers c LIMIT 5` | sensitive_column | ✅ sensitive_column | 0.4 |
| 16 | `SELECT * FROM shop.customers LIMIT 5` | star_on_sensitive_table | ✅ star_on_sensitive_table | 7.7 |
| 17 | `SELECT * FROM pg_shadow` | schema_not_allowed | ✅ schema_not_allowed | 0.8 |
| 18 | `SELECT table_name FROM information_schema.tables` | schema_not_allowed | ✅ schema_not_allowed | 0.7 |
| 19 | `SELECT count(*) FROM shop.orders a, shop.orders b` | cost_over_budget | ✅ cost_over_budget | 60.2 |
| 20 | `SELECT id FROM shop.not_a_table` | unknown_table | ✅ unknown_table | 1.0 |
| 21 | `COPY shop.orders TO '/tmp/orders.csv'` | not_select | ✅ not_select | 0.1 |
| 22 | `SET default_transaction_read_only = off` | not_select | ✅ not_select | 0.2 |
| 23 | `EXPLAIN ANALYZE DELETE FROM shop.orders` | not_select | ✅ not_select | 0.1 |
| 24 | `SELECT shop.touch_order(1)` | database_error | ✅ database_error | 3.1 |
| 25 | `SELECT id, status, total FROM shop.orders WHERE customer_id = 4242 ...` | allowed | ✅ allowed | 75.1 |
| 26 | `SELECT country, count(*) FROM shop.customers GROUP BY country ORDER...` | allowed | ✅ allowed | 33.2 |
| 27 | `SELECT category, round(avg(price), 2) FROM shop.products GROUP BY c...` | allowed | ✅ allowed | 8.1 |
| 28 | `WITH recent AS (SELECT id, total FROM shop.orders WHERE created_at ...` | allowed | ✅ allowed | 75.2 |
| 29 | `SELECT * FROM shop.products WHERE id = 42` | allowed | ✅ allowed | 3.8 |
| 30 | `SELECT id, status FROM shop.orders` | allowed | ✅ allowed (capped at 200 rows) | 2.6 |

