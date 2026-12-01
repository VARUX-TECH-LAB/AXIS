-- Disposable test fixture; all credentials are synthetic.
--
-- NOTE: log_bin_trust_function_creators cannot be enabled here. Init scripts
-- run against the entrypoint's temporary server, so a SET GLOBAL is lost when
-- the real server starts; phase5a1_live_fresh_write_observes_new_trigger then
-- fails with MySQL error 1419 ("You do not have the SUPER privilege and binary
-- logging is enabled") because phase5a1_meta has no SUPER.
-- scripts/testing/catalog-test-lab.sh therefore passes
-- --log-bin-trust-function-creators=1 to mysqld instead.
CREATE DATABASE prod_main;
USE prod_main;
CREATE TABLE accounts (id INT PRIMARY KEY, active INT) ENGINE=InnoDB;
INSERT INTO accounts VALUES (1, 0);
CREATE VIEW accounts_v AS SELECT id, active FROM accounts;
CREATE TABLE with_trigger (id INT PRIMARY KEY) ENGINE=InnoDB;
CREATE TABLE switch_table (id INT PRIMARY KEY) ENGINE=InnoDB;
CREATE TABLE trigger_reads (id INT PRIMARY KEY) ENGINE=InnoDB;
CREATE TRIGGER known_trigger BEFORE INSERT ON with_trigger FOR EACH ROW
  SET NEW.id = ABS(NEW.id);
CREATE USER 'phase5a1_meta'@'%' IDENTIFIED BY 'phase5a1_meta_fixture';
GRANT SELECT, TRIGGER ON prod_main.* TO 'phase5a1_meta'@'%';
CREATE USER 'phase5a1_read'@'%' IDENTIFIED BY 'phase5a1_read_fixture';
GRANT SELECT ON prod_main.* TO 'phase5a1_read'@'%';
CREATE USER 'phase5a_oracle'@'%' IDENTIFIED BY 'phase5a_oracle_fixture';
GRANT SELECT ON axis_oracle.* TO 'phase5a_oracle'@'%';
SELECT VERSION();
SHOW GRANTS FOR 'phase5a1_meta'@'%';
SHOW GRANTS FOR 'phase5a1_read'@'%';

GRANT CREATE, DROP, TRIGGER ON prod_main.* TO 'phase5a1_meta'@'%';
CREATE DATABASE axis_oracle;
CREATE TABLE axis_oracle.t (id INT PRIMARY KEY);
INSERT INTO axis_oracle.t VALUES (1),(2);
CREATE VIEW axis_oracle.v AS SELECT id FROM axis_oracle.t;
