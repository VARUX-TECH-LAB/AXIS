CREATE ROLE axis_app LOGIN;
CREATE SCHEMA private; CREATE TABLE private.accounts(id int);
CREATE SCHEMA hidden; CREATE TABLE hidden.accounts(id int);
GRANT USAGE ON SCHEMA private TO axis_app;
REVOKE ALL ON SCHEMA hidden FROM PUBLIC;
ALTER ROLE axis_app IN DATABASE axis_shadow SET search_path TO private,public;
SELECT r.rolname,d.datname,s.setconfig FROM pg_db_role_setting s JOIN pg_roles r ON r.oid=s.setrole JOIN pg_database d ON d.oid=s.setdatabase WHERE r.rolname='axis_app';
