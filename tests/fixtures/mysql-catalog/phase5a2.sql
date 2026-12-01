-- Disposable test fixture; all credentials are synthetic.
-- Experiment accounts from fk_visibility*.sh are removed first, then
-- partial revokes can be disabled for the global-SELECT proof.
DROP USER IF EXISTS 'vis_partial2'@'%', 'vis_schema'@'%', 'vis_global'@'%';
DROP DATABASE IF EXISTS vis_other_db;
DROP DATABASE IF EXISTS vis_parent_db;
SET GLOBAL partial_revokes = OFF;
SET GLOBAL log_bin_trust_function_creators = ON;

CREATE DATABASE prod_main;
CREATE DATABASE other_db;
CREATE DATABASE testdb;
USE prod_main;
CREATE TABLE accounts (id INT PRIMARY KEY, active INT) ENGINE=InnoDB;
INSERT INTO accounts VALUES (1, 0);
CREATE VIEW accounts_v AS SELECT id, active FROM accounts;
-- Items 1, 2: base table, no trigger, no foreign key.
CREATE TABLE plain_rw (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
-- Item 5: trigger regression.
CREATE TABLE with_trigger (id INT PRIMARY KEY) ENGINE=InnoDB;
CREATE TRIGGER known_trigger BEFORE INSERT ON with_trigger FOR EACH ROW
  SET NEW.id = ABS(NEW.id);
-- Item 3: writing referential actions, transitive and cross-schema.
CREATE TABLE fk_parent (id INT PRIMARY KEY) ENGINE=InnoDB;
CREATE TABLE fk_child_cascade (id INT PRIMARY KEY, pid INT,
  CONSTRAINT fk_child_cascade_p FOREIGN KEY (pid) REFERENCES fk_parent (id)
    ON DELETE CASCADE ON UPDATE RESTRICT) ENGINE=InnoDB;
CREATE TABLE fk_grandchild (id INT PRIMARY KEY, cid INT,
  CONSTRAINT fk_grandchild_c FOREIGN KEY (cid) REFERENCES fk_child_cascade (id)
    ON DELETE RESTRICT ON UPDATE CASCADE) ENGINE=InnoDB;
CREATE TABLE fk_child_setnull (id INT PRIMARY KEY, pid INT,
  CONSTRAINT fk_child_setnull_p FOREIGN KEY (pid) REFERENCES fk_parent (id)
    ON DELETE SET NULL) ENGINE=InnoDB;
CREATE TABLE other_db.fk_remote_child (id INT PRIMARY KEY, pid INT,
  CONSTRAINT fk_remote_child_p FOREIGN KEY (pid) REFERENCES prod_main.fk_parent (id)
    ON DELETE CASCADE) ENGINE=InnoDB;
-- Item 4: constraint checks only.
CREATE TABLE fk_restrict_parent (id INT PRIMARY KEY) ENGINE=InnoDB;
CREATE TABLE fk_restrict_child (id INT PRIMARY KEY, pid INT,
  CONSTRAINT fk_restrict_child_p FOREIGN KEY (pid) REFERENCES fk_restrict_parent (id)
    ON DELETE RESTRICT ON UPDATE NO ACTION) ENGINE=InnoDB;
CREATE TABLE fk_noaction_child (id INT PRIMARY KEY, pid INT,
  CONSTRAINT fk_noaction_child_p FOREIGN KEY (pid) REFERENCES fk_restrict_parent (id))
  ENGINE=InnoDB;
-- Item 6: a constraint added after the first decision.
CREATE TABLE switch_parent (id INT PRIMARY KEY) ENGINE=InnoDB;
CREATE TABLE switch_child (id INT PRIMARY KEY, pid INT) ENGINE=InnoDB;

-- Legitimate traffic corpus: Phase G replay table shape and names.
USE testdb;
CREATE TABLE g1_jdbc (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
CREATE TABLE g1_batch (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
CREATE TABLE g2_prisma (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
CREATE TABLE g2_parent (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
CREATE TABLE g2_child (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
CREATE TABLE g3_py (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
CREATE TABLE g3_go (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
CREATE TABLE g3_dotnet (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;

-- Catalog account with complete constraint visibility and schema TRIGGER.
CREATE USER 'phase5a2_meta'@'%' IDENTIFIED BY 'phase5a2_meta_fixture';
GRANT SELECT ON *.* TO 'phase5a2_meta'@'%';
GRANT TRIGGER ON prod_main.* TO 'phase5a2_meta'@'%';
GRANT TRIGGER ON other_db.* TO 'phase5a2_meta'@'%';
GRANT TRIGGER ON testdb.* TO 'phase5a2_meta'@'%';
-- Phase 5a.1 shape: schema-scoped SELECT and TRIGGER only.
CREATE USER 'phase5a2_schema'@'%' IDENTIFIED BY 'phase5a2_schema_fixture';
GRANT SELECT, TRIGGER ON prod_main.* TO 'phase5a2_schema'@'%';
-- Application account used by drivers through the relay.
CREATE USER 'phase5a2_app'@'%' IDENTIFIED BY 'phase5a2_app_fixture';
GRANT SELECT, INSERT, UPDATE, DELETE ON prod_main.* TO 'phase5a2_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON other_db.* TO 'phase5a2_app'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON testdb.* TO 'phase5a2_app'@'%';
-- Out-of-band DDL and fixture resets in tests.
CREATE USER 'phase5a2_admin'@'%' IDENTIFIED BY 'phase5a2_admin_fixture';
GRANT ALL ON prod_main.* TO 'phase5a2_admin'@'%';
GRANT ALL ON other_db.* TO 'phase5a2_admin'@'%';
GRANT ALL ON testdb.* TO 'phase5a2_admin'@'%';
GRANT SYSTEM_VARIABLES_ADMIN ON *.* TO 'phase5a2_admin'@'%';

SELECT VERSION(), @@GLOBAL.partial_revokes, @@GLOBAL.lower_case_table_names;
SHOW GRANTS FOR 'phase5a2_meta'@'%';
SHOW GRANTS FOR 'phase5a2_schema'@'%';
SHOW GRANTS FOR 'phase5a2_app'@'%';
SHOW GRANTS FOR 'phase5a2_admin'@'%';
SELECT CONSTRAINT_SCHEMA, TABLE_NAME, UNIQUE_CONSTRAINT_SCHEMA, REFERENCED_TABLE_NAME,
       UPDATE_RULE, DELETE_RULE
  FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS
 WHERE CONSTRAINT_SCHEMA IN ('prod_main', 'other_db', 'testdb')
 ORDER BY CONSTRAINT_SCHEMA, TABLE_NAME;

-- Two Phase G replay tables found while building the corpus.
USE testdb;
CREATE TABLE g1_batch_other (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
CREATE TABLE g_prisma (id INT PRIMARY KEY, note VARCHAR(64)) ENGINE=InnoDB;
SHOW TABLES;

CREATE TABLE prod_main.fk_self (id INT PRIMARY KEY, pid INT,
  FOREIGN KEY (pid) REFERENCES prod_main.fk_self(id) ON DELETE SET NULL)
  ENGINE=InnoDB;

GRANT SELECT ON performance_schema.* TO 'phase5a2_app'@'%';
SHOW GRANTS FOR 'phase5a2_app'@'%';
